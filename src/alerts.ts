import type { AlertPayload, DomainConfig, Env } from "./types";

interface Destination {
  kind: "slack" | "webhook";
  url: string;
}

async function getDestinations(env: Env, domain: DomainConfig): Promise<Destination[]> {
  const destinations: Destination[] = [];

  if (domain.slack_webhook_url) {
    destinations.push({ kind: "slack", url: domain.slack_webhook_url });
  }
  if (domain.webhook_url) {
    destinations.push({ kind: "webhook", url: domain.webhook_url });
  }

  const globalSlack = await env.DB.prepare("SELECT value FROM settings WHERE key = ? LIMIT 1")
    .bind("global_slack_webhook")
    .first<{ value: string }>();
  const globalWebhook = await env.DB.prepare("SELECT value FROM settings WHERE key = ? LIMIT 1")
    .bind("global_webhook_url")
    .first<{ value: string }>();

  if (globalSlack?.value) {
    destinations.push({ kind: "slack", url: globalSlack.value });
  } else if (env.GLOBAL_SLACK_WEBHOOK) {
    destinations.push({ kind: "slack", url: env.GLOBAL_SLACK_WEBHOOK });
  }

  if (globalWebhook?.value) {
    destinations.push({ kind: "webhook", url: globalWebhook.value });
  } else if (env.GLOBAL_WEBHOOK_URL) {
    destinations.push({ kind: "webhook", url: env.GLOBAL_WEBHOOK_URL });
  }

  const unique = new Map<string, Destination>();
  for (const destination of destinations) {
    unique.set(`${destination.kind}:${destination.url}`, destination);
  }
  return Array.from(unique.values());
}

function slackMessage(payload: AlertPayload): string {
  if (payload.kind === "dns_error") {
    return `DNS monitor error for ${payload.domain}: ${payload.error || payload.summary}`;
  }
  return `DNS change detected for ${payload.domain}: ${payload.summary}`;
}

async function sendSlack(url: string, payload: AlertPayload): Promise<Response> {
  return fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      text: slackMessage(payload),
      blocks: [
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `*DNSDetector* \n*Domain:* ${payload.domain} \n*Type:* ${payload.kind} \n*Summary:* ${payload.summary} \n*At:* ${payload.at}`
          }
        }
      ]
    })
  });
}

async function sendWebhook(url: string, payload: AlertPayload): Promise<Response> {
  return fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload)
  });
}

export async function dispatchAlerts(env: Env, domain: DomainConfig, payload: AlertPayload): Promise<void> {
  const destinations = await getDestinations(env, domain);
  if (destinations.length === 0) {
    return;
  }

  for (const destination of destinations) {
    try {
      const response =
        destination.kind === "slack" ? await sendSlack(destination.url, payload) : await sendWebhook(destination.url, payload);

      let responseBody = "";
      try {
        responseBody = (await response.text()).slice(0, 1000);
      } catch {
        responseBody = "";
      }

      await env.DB.prepare(
        "INSERT INTO alert_events(domain_id, kind, destination, status, response_status, response_body) VALUES(?, ?, ?, ?, ?, ?)"
      )
        .bind(domain.id, payload.kind, destination.url, response.ok ? "ok" : "error", response.status, responseBody)
        .run();
    } catch (error) {
      const errorMessage = String(error);
      await env.DB.prepare(
        "INSERT INTO alert_events(domain_id, kind, destination, status, response_body) VALUES(?, ?, ?, ?, ?)"
      )
        .bind(domain.id, payload.kind, destination.url, "error", errorMessage)
        .run();
      console.error(`Alert delivery failed for ${domain.domain}`, destination.url, error);
    }
  }
}
