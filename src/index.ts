import {
  cleanupExpiredSessions,
  clearSession,
  consumeOneTimeLoginToken,
  getAuthenticatedUserId,
  hasAnyUsers,
  issueSessionCookie,
  setPrimaryPassword,
  verifyLogin
} from "./auth";
import { dispatchAlerts } from "./alerts";
import { buildSnapshot, diffSnapshots, getRecordTypes, hashSnapshot, summarizeDiff } from "./dns";
import { getAllKnownRecordTypes } from "./dns-protocol";
import { renderDashboard, renderLoginPage, renderSetupPage } from "./html";
import {
  addDomain,
  deleteDomain,
  getChangeActivity,
  getDomainById,
  getSetting,
  insertChange,
  insertCheck,
  listDomains,
  listRecentChanges,
  updateDomain,
  updateDomainState,
  upsertSetting
} from "./store";
import type { AlertPayload, DomainConfig, DomainSnapshot, Env } from "./types";
import { normalizeDomainInput, sha256Hex, splitAndTrimCsv } from "./utils";

function htmlResponse(html: string, status = 200, headers?: HeadersInit): Response {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      ...(headers || {})
    }
  });
}

function redirect(path: string, opts?: { message?: string; error?: string; cookie?: string }): Response {
  const url = new URL(path, "https://localhost");
  if (opts?.message) {
    url.searchParams.set("msg", opts.message);
  }
  if (opts?.error) {
    url.searchParams.set("err", opts.error);
  }

  const headers = new Headers({
    Location: url.pathname + (url.search || "")
  });

  if (opts?.cookie) {
    headers.append("Set-Cookie", opts.cookie);
  }

  return new Response(null, { status: 302, headers });
}

function parseSnapshot(value: string | null): DomainSnapshot | null {
  if (!value) {
    return null;
  }

  try {
    const parsed = JSON.parse(value) as DomainSnapshot;
    if (!parsed || typeof parsed !== "object") {
      return null;
    }
    if (!Array.isArray(parsed.nameservers) || !parsed.records || typeof parsed.records !== "object") {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

async function monitorSingleDomain(
  env: Env,
  domainConfig: DomainConfig,
  recordTypesOverride?: string | null
): Promise<{ changed: boolean; warningCount: number; warnings: string[]; error?: string }> {
  const previousSnapshot = parseSnapshot(domainConfig.last_snapshot_json);

  try {
    const { snapshot, warnings } = await buildSnapshot(env, domainConfig.domain, recordTypesOverride);
    const snapshotCanonical = hashSnapshot(snapshot);
    const snapshotHash = await sha256Hex(snapshotCanonical);

    await insertCheck(env, domainConfig.id, "ok", {
      snapshotHash,
      nameservers: snapshot.nameservers
    });

    if (!previousSnapshot) {
      await updateDomainState(env, domainConfig.id, {
        snapshot,
        snapshotHash,
        nameservers: snapshot.nameservers,
        error: null,
        changed: false
      });

      return { changed: false, warningCount: warnings.length, warnings };
    }

    const previousSchemaVersion = previousSnapshot.schemaVersion || 1;
    const currentSchemaVersion = snapshot.schemaVersion || 1;
    if (previousSchemaVersion !== currentSchemaVersion) {
      await updateDomainState(env, domainConfig.id, {
        snapshot,
        snapshotHash,
        nameservers: snapshot.nameservers,
        error: null,
        changed: false
      });

      return { changed: false, warningCount: warnings.length, warnings };
    }

    const previousCanonical = hashSnapshot(previousSnapshot);
    const changed = previousCanonical !== snapshotCanonical;

    if (!changed) {
      await updateDomainState(env, domainConfig.id, {
        snapshot,
        snapshotHash,
        nameservers: snapshot.nameservers,
        error: null,
        changed: false
      });

      return { changed: false, warningCount: warnings.length, warnings };
    }

    const diff = diffSnapshots(previousSnapshot, snapshot);
    const summary = summarizeDiff(diff);

    await insertChange(
      env,
      domainConfig.id,
      summary,
      JSON.stringify(diff),
      JSON.stringify(previousSnapshot),
      JSON.stringify(snapshot)
    );

    await updateDomainState(env, domainConfig.id, {
      snapshot,
      snapshotHash,
      nameservers: snapshot.nameservers,
      error: null,
      changed: true
    });

    const alertPayload: AlertPayload = {
      kind: "dns_change",
      domain: domainConfig.domain,
      at: snapshot.checkedAt,
      summary,
      diff,
      previousSnapshot,
      currentSnapshot: snapshot
    };

    await dispatchAlerts(env, domainConfig, alertPayload);

    return { changed: true, warningCount: warnings.length, warnings };
  } catch (error) {
    const message = String(error);

    await insertCheck(env, domainConfig.id, "error", {
      error: message
    });

    await updateDomainState(env, domainConfig.id, {
      error: message,
      changed: false
    });

    await dispatchAlerts(env, domainConfig, {
      kind: "dns_error",
      domain: domainConfig.domain,
      at: new Date().toISOString(),
      summary: "DNS monitor failed",
      error: message
    });

    return { changed: false, warningCount: 0, warnings: [], error: message };
  }
}

function summarizeWarningsForFlash(warnings: string[]): string {
  if (warnings.length === 0) {
    return "";
  }

  const compact = warnings.map((warning) => warning.replace(/\s+/g, " ").trim()).filter(Boolean);
  if (compact.length === 0) {
    return "";
  }

  const maxChars = 240;
  let summary = compact[0];
  if (summary.length > maxChars) {
    return `${summary.slice(0, maxChars - 1)}...`;
  }

  for (let i = 1; i < compact.length; i += 1) {
    const candidate = `${summary} | ${compact[i]}`;
    if (candidate.length > maxChars) {
      summary = `${summary} (+${compact.length - i} more)`;
      break;
    }
    summary = candidate;
  }

  return summary;
}

async function runAllMonitors(env: Env): Promise<void> {
  const domains = (await listDomains(env)).filter((domain) => Boolean(domain.enabled));
  if (domains.length === 0) {
    return;
  }

  const recordTypesSetting = await getSetting(env, "check_record_types");

  const cursorRaw = await getSetting(env, "monitor_cursor");
  const parsed = cursorRaw ? Number.parseInt(cursorRaw, 10) : 0;
  const safeCursor = Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
  const index = safeCursor % domains.length;

  await monitorSingleDomain(env, domains[index], recordTypesSetting);
  await upsertSetting(env, "monitor_cursor", String((index + 1) % domains.length));
}

async function requireAuth(request: Request, env: Env): Promise<number | null> {
  return getAuthenticatedUserId(request, env);
}

function parseDomainForm(formData: FormData, enabledDefault = true): { domain: string; enabled: boolean; slackWebhookUrl?: string | null; webhookUrl?: string | null } {
  const domain = normalizeDomainInput(String(formData.get("domain") || ""));
  const enabled = enabledDefault ? true : formData.get("enabled") === "on";
  const slackWebhookUrl = String(formData.get("slack_webhook_url") || "").trim() || null;
  const webhookUrl = String(formData.get("webhook_url") || "").trim() || null;

  return {
    domain,
    enabled,
    slackWebhookUrl,
    webhookUrl
  };
}

async function renderHome(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const error = url.searchParams.get("err") || undefined;
  const message = url.searchParams.get("msg") || undefined;

  if (!(await hasAnyUsers(env))) {
    return htmlResponse(renderSetupPage({ error, message }));
  }

  const userId = await requireAuth(request, env);
  if (!userId) {
    return htmlResponse(renderLoginPage({ error, message }));
  }

  const [domains, changes, chart, globalSlackWebhook, globalWebhookUrl] = await Promise.all([
    listDomains(env),
    listRecentChanges(env, 30),
    getChangeActivity(env, 30),
    getSetting(env, "global_slack_webhook"),
    getSetting(env, "global_webhook_url")
  ]);

  const recordTypesSetting = await getSetting(env, "check_record_types");
  const recordTypeOptions = getAllKnownRecordTypes();
  const selectedRecordTypes = getRecordTypes(env, recordTypesSetting);

  return htmlResponse(
    renderDashboard({
      domains,
      changes,
      message,
      error,
      chartLabels: chart.labels,
      chartValues: chart.values,
      globalSlackWebhook: globalSlackWebhook || "",
      globalWebhookUrl: globalWebhookUrl || "",
      recordTypeOptions,
      selectedRecordTypes
    })
  );
}

async function handleOneTimeTokenLogin(request: Request, env: Env): Promise<Response | null> {
  const url = new URL(request.url);
  const loginToken = url.searchParams.get("login_token");
  if (!loginToken) {
    return null;
  }

  if (!(await hasAnyUsers(env))) {
    return redirect("/", { error: "Run setup first" });
  }

  const userId = await consumeOneTimeLoginToken(env, loginToken);
  if (!userId) {
    return redirect("/", { error: "Login link is invalid or expired" });
  }

  const cookie = await issueSessionCookie(env, userId);
  return redirect("/", { message: "Logged in via one-time link", cookie });
}

async function handleSetup(request: Request, env: Env): Promise<Response> {
  if (await hasAnyUsers(env)) {
    return redirect("/", { error: "Setup already completed" });
  }

  const formData = await request.formData();
  const password = String(formData.get("password") || "");
  if (password.length === 0) {
    return redirect("/", { error: "Password cannot be empty" });
  }

  const userId = await setPrimaryPassword(env, password);

  const globalSlackWebhook = String(formData.get("global_slack_webhook") || "").trim();
  const globalWebhookUrl = String(formData.get("global_webhook_url") || "").trim();

  await upsertSetting(env, "global_slack_webhook", globalSlackWebhook);
  await upsertSetting(env, "global_webhook_url", globalWebhookUrl);

  const domainsCsv = String(formData.get("domains_csv") || "");
  const domains = splitAndTrimCsv(domainsCsv);

  for (const domain of domains) {
    try {
      await addDomain(env, {
        domain,
        enabled: true,
        slackWebhookUrl: null,
        webhookUrl: null
      });
    } catch (error) {
      console.error("Failed to seed domain", domain, error);
    }
  }

  const cookie = await issueSessionCookie(env, userId);
  return redirect("/", { message: "Setup complete", cookie });
}

async function handleLogin(request: Request, env: Env): Promise<Response> {
  if (!(await hasAnyUsers(env))) {
    return redirect("/", { error: "Run setup first" });
  }

  const formData = await request.formData();
  const password = String(formData.get("password") || "");

  const userId = await verifyLogin(env, password);
  if (!userId) {
    return redirect("/", { error: "Invalid password" });
  }

  const cookie = await issueSessionCookie(env, userId);
  return redirect("/", { message: "Logged in", cookie });
}

async function handleLogout(request: Request, env: Env): Promise<Response> {
  const cookie = await clearSession(request, env);
  return redirect("/", { message: "Logged out", cookie });
}

async function handleAddDomain(request: Request, env: Env): Promise<Response> {
  const userId = await requireAuth(request, env);
  if (!userId) {
    return redirect("/", { error: "Please login" });
  }

  const formData = await request.formData();

  try {
    const input = parseDomainForm(formData, true);
    await addDomain(env, input);
    return redirect("/", { message: `Added ${input.domain}` });
  } catch (error) {
    return redirect("/", { error: String(error) });
  }
}

async function handleUpdateDomain(request: Request, env: Env, domainId: number): Promise<Response> {
  const userId = await requireAuth(request, env);
  if (!userId) {
    return redirect("/", { error: "Please login" });
  }

  const existing = await getDomainById(env, domainId);
  if (!existing) {
    return redirect("/", { error: "Domain not found" });
  }

  const formData = await request.formData();

  try {
    const input = parseDomainForm(formData, false);
    await updateDomain(env, domainId, input);
    return redirect("/", { message: `Updated ${input.domain}` });
  } catch (error) {
    return redirect("/", { error: String(error) });
  }
}

async function handleDeleteDomain(request: Request, env: Env, domainId: number): Promise<Response> {
  const userId = await requireAuth(request, env);
  if (!userId) {
    return redirect("/", { error: "Please login" });
  }

  const existing = await getDomainById(env, domainId);
  if (!existing) {
    return redirect("/", { error: "Domain not found" });
  }

  await deleteDomain(env, domainId);
  return redirect("/", { message: `Deleted ${existing.domain}` });
}

async function handleManualCheck(request: Request, env: Env, domainId: number): Promise<Response> {
  const userId = await requireAuth(request, env);
  if (!userId) {
    return redirect("/", { error: "Please login" });
  }

  const domain = await getDomainById(env, domainId);
  if (!domain) {
    return redirect("/", { error: "Domain not found" });
  }

  const recordTypesSetting = await getSetting(env, "check_record_types");
  const result = await monitorSingleDomain(env, domain, recordTypesSetting);
  if (result.error) {
    return redirect("/", { error: `Check failed for ${domain.domain}: ${result.error}` });
  }

  const status = result.changed ? "changes detected" : "no changes";
  if (result.warningCount === 0) {
    return redirect("/", { message: `Checked ${domain.domain}: ${status}` });
  }

  const warningSummary = summarizeWarningsForFlash(result.warnings);
  const warningText = warningSummary
    ? `warnings: ${result.warningCount}. ${warningSummary}`
    : `warnings: ${result.warningCount}`;
  return redirect("/", { message: `Checked ${domain.domain}: ${status}, ${warningText}` });
}

async function handleUpdateSettings(request: Request, env: Env): Promise<Response> {
  const userId = await requireAuth(request, env);
  if (!userId) {
    return redirect("/", { error: "Please login" });
  }

  const formData = await request.formData();
  const globalSlackWebhook = String(formData.get("global_slack_webhook") || "").trim();
  const globalWebhookUrl = String(formData.get("global_webhook_url") || "").trim();
  const selectedTypes = formData.getAll("record_types").map((value) => String(value).trim().toUpperCase()).filter(Boolean);
  const allowedTypes = new Set(getAllKnownRecordTypes());
  const filteredTypes = selectedTypes.filter((type) => allowedTypes.has(type));

  await upsertSetting(env, "global_slack_webhook", globalSlackWebhook);
  await upsertSetting(env, "global_webhook_url", globalWebhookUrl);
  if (filteredTypes.length === 0) {
    return redirect("/", { error: "Select at least one DNS record type to monitor." });
  }
  await upsertSetting(env, "check_record_types", filteredTypes.join(","));

  return redirect("/", { message: "Global settings saved" });
}

export default {
  async fetch(request, env, _ctx): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET" && path === "/") {
      const tokenLogin = await handleOneTimeTokenLogin(request, env);
      if (tokenLogin) {
        return tokenLogin;
      }
      return renderHome(request, env);
    }

    if (request.method === "GET" && path === "/health") {
      return new Response(JSON.stringify({ ok: true, at: new Date().toISOString() }), {
        headers: {
          "content-type": "application/json"
        }
      });
    }

    if (request.method === "POST" && path === "/setup") {
      return handleSetup(request, env);
    }

    if (request.method === "POST" && path === "/login") {
      return handleLogin(request, env);
    }

    if (request.method === "POST" && path === "/logout") {
      return handleLogout(request, env);
    }

    if (request.method === "POST" && path === "/domains/add") {
      return handleAddDomain(request, env);
    }

    if (request.method === "POST" && path === "/settings/update") {
      return handleUpdateSettings(request, env);
    }

    const domainRoute = path.match(/^\/domains\/(\d+)\/(update|delete|check)$/);
    if (request.method === "POST" && domainRoute) {
      const domainId = Number.parseInt(domainRoute[1], 10);
      const action = domainRoute[2];

      if (action === "update") {
        return handleUpdateDomain(request, env, domainId);
      }
      if (action === "delete") {
        return handleDeleteDomain(request, env, domainId);
      }
      if (action === "check") {
        return handleManualCheck(request, env, domainId);
      }
    }

    return new Response("Not found", { status: 404 });
  },

  async scheduled(_event, env, ctx): Promise<void> {
    ctx.waitUntil(
      (async () => {
        await cleanupExpiredSessions(env);
        await runAllMonitors(env);
      })()
    );
  }
} satisfies ExportedHandler<Env>;
