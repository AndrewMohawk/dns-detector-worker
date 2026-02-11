import type { Env, User } from "./types";
import { clearCookie, makeCookie, parseCookies, randomToken, sha256Hex, toBase64, toInt } from "./utils";

const PBKDF2_ITERATIONS = 100_000;
const KEY_BITS = 256;

function formatSqliteUtcDate(ms: number): string {
  return new Date(ms).toISOString().slice(0, 19).replace("T", " ");
}

function parseSessionExpiresAtMs(expiresAt: string): number {
  const trimmed = expiresAt.trim();
  const sqliteDateRegex = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/;
  const normalized = sqliteDateRegex.test(trimmed) ? `${trimmed.replace(" ", "T")}Z` : trimmed;
  const parsed = Date.parse(normalized);
  return Number.isFinite(parsed) ? parsed : 0;
}

function fromBase64(value: string): Uint8Array {
  const decoded = atob(value);
  const out = new Uint8Array(decoded.length);
  for (let i = 0; i < decoded.length; i += 1) {
    out[i] = decoded.charCodeAt(i);
  }
  return out;
}

async function hashPassword(password: string, saltBytes: Uint8Array): Promise<string> {
  // Ensure salt is backed by a plain ArrayBuffer for TS BufferSource compatibility.
  const salt = Uint8Array.from(saltBytes);
  const keyMaterial = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256"
    },
    keyMaterial,
    KEY_BITS
  );
  return toBase64(bits);
}

function timingSafeEqual(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  if (aBytes.length !== bBytes.length) {
    return false;
  }

  let diff = 0;
  for (let i = 0; i < aBytes.length; i += 1) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

export async function hasAnyUsers(env: Env): Promise<boolean> {
  const result = await env.DB.prepare("SELECT id FROM users LIMIT 1").first<{ id: number }>();
  return Boolean(result);
}

export async function createInitialUser(env: Env, password: string): Promise<number> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt);
  const insert = await env.DB.prepare(
    "INSERT INTO users(password_salt, password_hash) VALUES(?, ?)"
  )
    .bind(toBase64(salt), hash)
    .run();

  if (!insert.success || !insert.meta.last_row_id) {
    throw new Error("Failed to create user");
  }

  return Number(insert.meta.last_row_id);
}

export async function setPrimaryPassword(env: Env, password: string): Promise<number> {
  const existing = await env.DB.prepare("SELECT id FROM users ORDER BY id ASC LIMIT 1").first<{ id: number }>();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const hash = await hashPassword(password, salt);

  if (existing) {
    await env.DB.prepare("UPDATE users SET password_salt = ?, password_hash = ? WHERE id = ?")
      .bind(toBase64(salt), hash, existing.id)
      .run();
    return existing.id;
  }

  return createInitialUser(env, password);
}

export async function verifyLogin(env: Env, password: string): Promise<number | null> {
  const user = await env.DB.prepare("SELECT id, password_salt, password_hash FROM users LIMIT 1").first<User>();
  if (!user) {
    return null;
  }

  let expectedHash = "";
  try {
    expectedHash = await hashPassword(password, fromBase64(user.password_salt));
  } catch (error) {
    console.error("Failed to verify password hash", error);
    return null;
  }

  if (!timingSafeEqual(expectedHash, user.password_hash)) {
    return null;
  }

  return user.id;
}

function getCookieName(env: Env): string {
  return env.AUTH_COOKIE_NAME || "dnsdetector_session";
}

export function getSessionTtlHours(env: Env): number {
  return toInt(env.SESSION_TTL_HOURS ?? null, 168);
}

export async function issueSessionCookie(env: Env, userId: number): Promise<string> {
  const rawToken = randomToken(32);
  const tokenHash = await sha256Hex(rawToken);
  const ttlHours = getSessionTtlHours(env);
  const expiresAt = formatSqliteUtcDate(Date.now() + ttlHours * 60 * 60 * 1000);

  await env.DB.prepare("INSERT INTO sessions(user_id, token_hash, expires_at) VALUES(?, ?, ?)")
    .bind(userId, tokenHash, expiresAt)
    .run();

  return makeCookie(getCookieName(env), rawToken, ttlHours * 60 * 60);
}

export async function consumeOneTimeLoginToken(env: Env, rawToken: string): Promise<number | null> {
  const tokenHash = await sha256Hex(rawToken);
  const session = await env.DB.prepare(
    "SELECT user_id, expires_at FROM sessions WHERE token_hash = ? LIMIT 1"
  )
    .bind(tokenHash)
    .first<{ user_id: number; expires_at: string }>();

  if (!session) {
    return null;
  }

  if (parseSessionExpiresAtMs(session.expires_at) <= Date.now()) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
    return null;
  }

  await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
  return session.user_id;
}

export async function getAuthenticatedUserId(request: Request, env: Env): Promise<number | null> {
  const cookieHeader = request.headers.get("Cookie");
  const cookies = parseCookies(cookieHeader);
  const token = cookies[getCookieName(env)];

  if (!token) {
    return null;
  }

  const tokenHash = await sha256Hex(token);
  const session = await env.DB.prepare(
    "SELECT user_id, expires_at FROM sessions WHERE token_hash = ? LIMIT 1"
  )
    .bind(tokenHash)
    .first<{ user_id: number; expires_at: string }>();

  if (!session) {
    return null;
  }

  if (parseSessionExpiresAtMs(session.expires_at) <= Date.now()) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
    return null;
  }

  return session.user_id;
}

export async function clearSession(request: Request, env: Env): Promise<string> {
  const cookieHeader = request.headers.get("Cookie");
  const cookies = parseCookies(cookieHeader);
  const token = cookies[getCookieName(env)];

  if (token) {
    const tokenHash = await sha256Hex(token);
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
  }

  return clearCookie(getCookieName(env));
}

export async function cleanupExpiredSessions(env: Env): Promise<void> {
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?").bind(formatSqliteUtcDate(Date.now())).run();
}
