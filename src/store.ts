import type { ChangeEvent, DomainConfig, DomainSnapshot, Env } from "./types";
import { nowIso, normalizeDomainInput } from "./utils";

interface DomainInput {
  domain: string;
  enabled: boolean;
  slackWebhookUrl?: string | null;
  webhookUrl?: string | null;
}

export async function listDomains(env: Env): Promise<DomainConfig[]> {
  const result = await env.DB.prepare("SELECT * FROM domains ORDER BY domain ASC").all<DomainConfig>();
  return result.results || [];
}

export async function getDomainById(env: Env, id: number): Promise<DomainConfig | null> {
  const row = await env.DB.prepare("SELECT * FROM domains WHERE id = ? LIMIT 1").bind(id).first<DomainConfig>();
  return row || null;
}

export async function addDomain(env: Env, input: DomainInput): Promise<number> {
  const domain = normalizeDomainInput(input.domain);
  const insert = await env.DB.prepare(
    `INSERT INTO domains(domain, enabled, slack_webhook_url, webhook_url, created_at, updated_at)
     VALUES(?, ?, ?, ?, ?, ?)`
  )
    .bind(
      domain,
      input.enabled ? 1 : 0,
      input.slackWebhookUrl || null,
      input.webhookUrl || null,
      nowIso(),
      nowIso()
    )
    .run();

  if (!insert.success || !insert.meta.last_row_id) {
    throw new Error("Failed to create domain");
  }

  return Number(insert.meta.last_row_id);
}

export async function updateDomain(env: Env, id: number, input: DomainInput): Promise<void> {
  const domain = normalizeDomainInput(input.domain);
  await env.DB.prepare(
    `UPDATE domains
     SET domain = ?,
         enabled = ?,
         slack_webhook_url = ?,
         webhook_url = ?,
         updated_at = ?
     WHERE id = ?`
  )
    .bind(domain, input.enabled ? 1 : 0, input.slackWebhookUrl || null, input.webhookUrl || null, nowIso(), id)
    .run();
}

export async function deleteDomain(env: Env, id: number): Promise<void> {
  await env.DB.prepare("DELETE FROM domains WHERE id = ?").bind(id).run();
}

export async function upsertSetting(env: Env, key: string, value: string): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
  )
    .bind(key, value)
    .run();
}

export async function getSetting(env: Env, key: string): Promise<string | null> {
  const row = await env.DB.prepare("SELECT value FROM settings WHERE key = ? LIMIT 1").bind(key).first<{ value: string }>();
  return row?.value || null;
}

export async function listRecentChanges(env: Env, limit = 30): Promise<ChangeEvent[]> {
  const result = await env.DB.prepare(
    `SELECT ce.id,
            ce.domain_id,
            ce.changed_at,
            ce.summary,
            ce.diff_json,
            ce.previous_snapshot_json,
            ce.current_snapshot_json,
            d.domain
     FROM change_events ce
     INNER JOIN domains d ON d.id = ce.domain_id
     ORDER BY ce.changed_at DESC
     LIMIT ?`
  )
    .bind(limit)
    .all<ChangeEvent>();

  return result.results || [];
}

export async function getChangeActivity(env: Env, dayWindow = 30): Promise<{ labels: string[]; values: number[] }> {
  const result = await env.DB.prepare(
    `SELECT substr(changed_at, 1, 10) AS bucket, COUNT(*) AS count
     FROM change_events
     WHERE changed_at >= datetime('now', ?)
     GROUP BY substr(changed_at, 1, 10)
     ORDER BY bucket ASC`
  )
    .bind(`-${dayWindow} days`)
    .all<{ bucket: string; count: number }>();

  const map = new Map<string, number>();
  for (const row of result.results || []) {
    map.set(row.bucket, row.count);
  }

  const labels: string[] = [];
  const values: number[] = [];
  for (let i = dayWindow - 1; i >= 0; i -= 1) {
    const d = new Date();
    d.setUTCDate(d.getUTCDate() - i);
    const day = d.toISOString().slice(0, 10);
    labels.push(day);
    values.push(map.get(day) || 0);
  }

  return { labels, values };
}

export async function updateDomainState(
  env: Env,
  domainId: number,
  state: {
    snapshot?: DomainSnapshot;
    snapshotHash?: string;
    nameservers?: string[];
    error?: string | null;
    changed?: boolean;
  }
): Promise<void> {
  await env.DB.prepare(
    `UPDATE domains
     SET last_snapshot_json = COALESCE(?, last_snapshot_json),
         last_snapshot_hash = COALESCE(?, last_snapshot_hash),
         last_ns_json = COALESCE(?, last_ns_json),
         last_checked_at = ?,
         last_change_at = CASE WHEN ? = 1 THEN ? ELSE last_change_at END,
         last_error = ?,
         updated_at = ?
     WHERE id = ?`
  )
    .bind(
      state.snapshot ? JSON.stringify(state.snapshot) : null,
      state.snapshotHash || null,
      state.nameservers ? JSON.stringify(state.nameservers) : null,
      nowIso(),
      state.changed ? 1 : 0,
      nowIso(),
      state.error || null,
      nowIso(),
      domainId
    )
    .run();
}

export async function insertCheck(
  env: Env,
  domainId: number,
  status: "ok" | "error",
  opts?: { error?: string; snapshotHash?: string; nameservers?: string[] }
): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO checks(domain_id, status, checked_at, error_message, snapshot_hash, ns_json)
     VALUES(?, ?, ?, ?, ?, ?)`
  )
    .bind(domainId, status, nowIso(), opts?.error || null, opts?.snapshotHash || null, opts?.nameservers ? JSON.stringify(opts.nameservers) : null)
    .run();
}

export async function insertChange(
  env: Env,
  domainId: number,
  summary: string,
  diffJson: string,
  previousSnapshotJson: string | null,
  currentSnapshotJson: string
): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO change_events(domain_id, changed_at, summary, diff_json, previous_snapshot_json, current_snapshot_json)
     VALUES(?, ?, ?, ?, ?, ?)`
  )
    .bind(domainId, nowIso(), summary, diffJson, previousSnapshotJson, currentSnapshotJson)
    .run();
}
