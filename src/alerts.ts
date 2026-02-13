import type { AlertPayload, DomainConfig, Env } from "./types";

interface Destination {
  kind: "slack" | "webhook";
  url: string;
}

interface NormalizedChange {
  type: string;
  before: string[];
  after: string[];
  added: string[];
  removed: string[];
}

interface WebhookEnvelope {
  version: string;
  source: "dnsdetector";
  eventType: "dns_change" | "dns_error";
  domain: string;
  at: string;
  summary: string;
  error?: string;
  changes?: NormalizedChange[];
  nameservers?: {
    changed: boolean;
    before: string[];
    after: string[];
    added: string[];
    removed: string[];
  };
  diff?: AlertPayload["diff"];
  previousSnapshot?: AlertPayload["previousSnapshot"];
  currentSnapshot?: AlertPayload["currentSnapshot"];
}

function uniqueSorted(values: string[] | undefined): string[] {
  return Array.from(new Set(values || [])).sort();
}

function valueDiff(before: string[], after: string[]): { added: string[]; removed: string[] } {
  const beforeSet = new Set(before);
  const afterSet = new Set(after);
  const added = after.filter((item) => !beforeSet.has(item));
  const removed = before.filter((item) => !afterSet.has(item));
  return { added, removed };
}

function buildNormalizedChanges(payload: AlertPayload): NormalizedChange[] {
  if (payload.kind !== "dns_change") {
    return [];
  }

  const beforeRecords = payload.previousSnapshot?.records || {};
  const afterRecords = payload.currentSnapshot?.records || {};
  const allTypes = new Set<string>([
    ...Object.keys(beforeRecords),
    ...Object.keys(afterRecords),
    ...(payload.diff?.changedTypes || [])
  ]);

  return Array.from(allTypes)
    .sort()
    .map((type) => {
      const before = uniqueSorted(beforeRecords[type]);
      const after = uniqueSorted(afterRecords[type]);
      const delta = valueDiff(before, after);
      return {
        type,
        before,
        after,
        added: delta.added,
        removed: delta.removed
      };
    })
    .filter((change) => change.added.length > 0 || change.removed.length > 0);
}

function buildNameserverDetails(payload: AlertPayload): WebhookEnvelope["nameservers"] {
  if (payload.kind !== "dns_change") {
    return undefined;
  }

  const before = uniqueSorted(payload.previousSnapshot?.nameservers);
  const after = uniqueSorted(payload.currentSnapshot?.nameservers);
  const delta = valueDiff(before, after);

  return {
    changed: delta.added.length > 0 || delta.removed.length > 0,
    before,
    after,
    added: delta.added,
    removed: delta.removed
  };
}

function formatValueList(values: string[], maxValues = 3): string {
  if (values.length === 0) {
    return "(none)";
  }
  if (values.length <= maxValues) {
    return values.join(", ");
  }
  return `${values.slice(0, maxValues).join(", ")} (+${values.length - maxValues} more)`;
}

function buildSlackChangeDetails(payload: AlertPayload): string {
  if (payload.kind !== "dns_change") {
    return payload.error || "Unknown DNS monitor error";
  }

  const lines: string[] = [];
  const nameservers = buildNameserverDetails(payload);
  if (nameservers?.changed) {
    lines.push(`- NS: ${formatValueList(nameservers.before)} -> ${formatValueList(nameservers.after)}`);
  }

  const changes = buildNormalizedChanges(payload);
  const maxLines = 10;
  for (const change of changes.slice(0, maxLines - lines.length)) {
    lines.push(`- ${change.type}: ${formatValueList(change.before)} -> ${formatValueList(change.after)}`);
  }
  if (changes.length + (nameservers?.changed ? 1 : 0) > maxLines) {
    lines.push(`- ...and ${changes.length + (nameservers?.changed ? 1 : 0) - maxLines} more changes`);
  }

  return lines.length > 0 ? lines.join("\n") : "- No value-level delta available";
}

export function buildWebhookEnvelope(payload: AlertPayload): WebhookEnvelope {
  if (payload.kind === "dns_error") {
    return {
      version: "2026-02-12",
      source: "dnsdetector",
      eventType: payload.kind,
      domain: payload.domain,
      at: payload.at,
      summary: payload.summary,
      error: payload.error || payload.summary
    };
  }

  return {
    version: "2026-02-12",
    source: "dnsdetector",
    eventType: payload.kind,
    domain: payload.domain,
    at: payload.at,
    summary: payload.summary,
    changes: buildNormalizedChanges(payload),
    nameservers: buildNameserverDetails(payload),
    diff: payload.diff,
    previousSnapshot: payload.previousSnapshot || null,
    currentSnapshot: payload.currentSnapshot
  };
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
  return `DNS change detected for ${payload.domain}: ${payload.summary}\n${buildSlackChangeDetails(payload)}`;
}

async function sendSlack(url: string, payload: AlertPayload): Promise<Response> {
  const details = buildSlackChangeDetails(payload);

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
            text:
              `*DNSDetector*\n*Domain:* ${payload.domain}\n*Type:* ${payload.kind}\n*Summary:* ${payload.summary}\n*At:* ${payload.at}` +
              `\n*Details:*\n${details}`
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
    body: JSON.stringify(buildWebhookEnvelope(payload))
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
