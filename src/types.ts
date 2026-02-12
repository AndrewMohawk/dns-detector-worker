export interface Env {
  DB: D1Database;
  AUTH_COOKIE_NAME?: string;
  SESSION_TTL_HOURS?: string;
  GLOBAL_SLACK_WEBHOOK?: string;
  GLOBAL_WEBHOOK_URL?: string;
  RECURSIVE_DOH_URL?: string;
  CHECK_RECORD_TYPES?: string;
  AUTHORITATIVE_QUERY_DELAY_MS?: string;
  AUTHORITATIVE_PER_QUERY_TIMEOUT_MS?: string;
  DOH_TIMEOUT_MS?: string;
}

export interface User {
  id: number;
  password_salt: string;
  password_hash: string;
}

export interface Session {
  id: number;
  user_id: number;
  token_hash: string;
  expires_at: string;
}

export interface DomainConfig {
  id: number;
  domain: string;
  enabled: number;
  slack_webhook_url: string | null;
  webhook_url: string | null;
  last_snapshot_json: string | null;
  last_snapshot_hash: string | null;
  last_checked_at: string | null;
  last_change_at: string | null;
  last_error: string | null;
  last_ns_json: string | null;
  created_at: string;
  updated_at: string;
}

export interface DomainSnapshot {
  domain: string;
  nameservers: string[];
  records: Record<string, string[]>;
  checkedAt: string;
  schemaVersion?: number;
}

export interface SnapshotDiff {
  nameserverChanged: boolean;
  changedTypes: string[];
  added: Record<string, string[]>;
  removed: Record<string, string[]>;
}

export interface ChangeEvent {
  id: number;
  domain_id: number;
  changed_at: string;
  summary: string;
  diff_json: string;
  previous_snapshot_json: string | null;
  current_snapshot_json: string;
  domain: string;
}

export interface AlertPayload {
  kind: "dns_change" | "dns_error";
  domain: string;
  at: string;
  summary: string;
  diff?: SnapshotDiff;
  error?: string;
  currentSnapshot?: DomainSnapshot;
  previousSnapshot?: DomainSnapshot | null;
}
