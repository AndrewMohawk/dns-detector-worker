import assert from "node:assert/strict";
import test from "node:test";

import {
  consumeOneTimeLoginToken,
  getAuthenticatedUserId,
  issueSessionCookie,
  setPrimaryPassword,
  verifyLogin
} from "../src/auth";
import type { Env } from "../src/types";
import { sha256Hex } from "../src/utils";

interface UserRow {
  id: number;
  password_salt: string;
  password_hash: string;
}

interface SessionRow {
  id: number;
  user_id: number;
  token_hash: string;
  expires_at: string;
}

function normalizeSql(sql: string): string {
  return sql.replace(/\s+/g, " ").trim();
}

function toSqliteUtcDate(ms: number): string {
  return new Date(ms).toISOString().slice(0, 19).replace("T", " ");
}

class MockStatement {
  private binds: unknown[] = [];

  constructor(
    private readonly db: MockD1,
    private readonly sql: string
  ) {}

  bind(...values: unknown[]): this {
    this.binds = values;
    return this;
  }

  async first<T>(): Promise<T | null> {
    return this.db.first(this.sql, this.binds) as T | null;
  }

  async run(): Promise<{ success: boolean; meta: { last_row_id: number } }> {
    return this.db.run(this.sql, this.binds);
  }
}

class MockD1 {
  users: UserRow[] = [];

  sessions: SessionRow[] = [];

  private nextUserId = 1;

  private nextSessionId = 1;

  prepare(sql: string): MockStatement {
    return new MockStatement(this, sql);
  }

  first(sql: string, binds: unknown[]): unknown | null {
    const normalized = normalizeSql(sql);

    if (normalized === "SELECT id FROM users LIMIT 1") {
      return this.users.length > 0 ? { id: this.users[0].id } : null;
    }

    if (normalized === "SELECT id FROM users ORDER BY id ASC LIMIT 1") {
      return this.users.length > 0 ? { id: this.users[0].id } : null;
    }

    if (normalized === "SELECT id, password_salt, password_hash FROM users LIMIT 1") {
      return this.users.length > 0 ? { ...this.users[0] } : null;
    }

    if (normalized === "SELECT user_id, expires_at FROM sessions WHERE token_hash = ? LIMIT 1") {
      const tokenHash = String(binds[0] ?? "");
      const found = this.sessions.find((row) => row.token_hash === tokenHash);
      if (!found) {
        return null;
      }
      return {
        user_id: found.user_id,
        expires_at: found.expires_at
      };
    }

    throw new Error(`Unsupported first() SQL in test mock: ${normalized}`);
  }

  run(sql: string, binds: unknown[]): { success: boolean; meta: { last_row_id: number } } {
    const normalized = normalizeSql(sql);

    if (normalized === "INSERT INTO users(password_salt, password_hash) VALUES(?, ?)") {
      const row: UserRow = {
        id: this.nextUserId,
        password_salt: String(binds[0] ?? ""),
        password_hash: String(binds[1] ?? "")
      };
      this.nextUserId += 1;
      this.users.push(row);
      return { success: true, meta: { last_row_id: row.id } };
    }

    if (normalized === "UPDATE users SET password_salt = ?, password_hash = ? WHERE id = ?") {
      const id = Number(binds[2]);
      const row = this.users.find((item) => item.id === id);
      if (!row) {
        return { success: false, meta: { last_row_id: 0 } };
      }
      row.password_salt = String(binds[0] ?? "");
      row.password_hash = String(binds[1] ?? "");
      return { success: true, meta: { last_row_id: 0 } };
    }

    if (normalized === "INSERT INTO sessions(user_id, token_hash, expires_at) VALUES(?, ?, ?)") {
      const row: SessionRow = {
        id: this.nextSessionId,
        user_id: Number(binds[0]),
        token_hash: String(binds[1] ?? ""),
        expires_at: String(binds[2] ?? "")
      };
      this.nextSessionId += 1;
      this.sessions.push(row);
      return { success: true, meta: { last_row_id: row.id } };
    }

    if (normalized === "DELETE FROM sessions WHERE token_hash = ?") {
      const tokenHash = String(binds[0] ?? "");
      this.sessions = this.sessions.filter((row) => row.token_hash !== tokenHash);
      return { success: true, meta: { last_row_id: 0 } };
    }

    if (normalized === "DELETE FROM sessions WHERE expires_at <= ?") {
      const expiresAt = String(binds[0] ?? "");
      this.sessions = this.sessions.filter((row) => row.expires_at > expiresAt);
      return { success: true, meta: { last_row_id: 0 } };
    }

    throw new Error(`Unsupported run() SQL in test mock: ${normalized}`);
  }
}

function createEnv(): { env: Env; db: MockD1 } {
  const db = new MockD1();
  const env = {
    DB: db as unknown as D1Database,
    AUTH_COOKIE_NAME: "dnsdetector_session",
    SESSION_TTL_HOURS: "1"
  } satisfies Env;

  return { env, db };
}

function cookieHeader(setCookie: string): string {
  const firstPart = setCookie.split(";")[0];
  return firstPart;
}

test("setPrimaryPassword + verifyLogin authenticates expected password", async () => {
  const { env } = createEnv();

  const userId = await setPrimaryPassword(env, "correct-horse-battery-staple");
  assert.equal(typeof userId, "number");

  const okLogin = await verifyLogin(env, "correct-horse-battery-staple");
  assert.equal(okLogin, userId);

  const badLogin = await verifyLogin(env, "wrong-password");
  assert.equal(badLogin, null);
});

test("verifyLogin handles corrupt stored salt/hash without throwing", async () => {
  const { env, db } = createEnv();

  await setPrimaryPassword(env, "abc123");
  db.users[0].password_salt = "!!!not-base64!!!";

  const originalConsoleError = console.error;
  console.error = () => {};
  try {
    const result = await verifyLogin(env, "abc123");
    assert.equal(result, null);
  } finally {
    console.error = originalConsoleError;
  }
});

test("issued session cookie authenticates user and expired sessions are rejected", async () => {
  const { env, db } = createEnv();

  const userId = await setPrimaryPassword(env, "session-test");
  const setCookie = await issueSessionCookie(env, userId);

  const request = new Request("https://example.com", {
    headers: {
      Cookie: cookieHeader(setCookie)
    }
  });

  const authenticated = await getAuthenticatedUserId(request, env);
  assert.equal(authenticated, userId);

  db.sessions[0].expires_at = toSqliteUtcDate(Date.now() - 60_000);
  const expired = await getAuthenticatedUserId(request, env);
  assert.equal(expired, null);
});

test("one-time login token works once for sqlite and ISO timestamps", async () => {
  const { env, db } = createEnv();
  const userId = await setPrimaryPassword(env, "token-test");

  const sqliteRaw = "sqlite-token-raw";
  db.sessions.push({
    id: 1,
    user_id: userId,
    token_hash: await sha256Hex(sqliteRaw),
    expires_at: toSqliteUtcDate(Date.now() + 60_000)
  });

  const sqliteFirst = await consumeOneTimeLoginToken(env, sqliteRaw);
  assert.equal(sqliteFirst, userId);

  const sqliteSecond = await consumeOneTimeLoginToken(env, sqliteRaw);
  assert.equal(sqliteSecond, null);

  const isoRaw = "iso-token-raw";
  db.sessions.push({
    id: 2,
    user_id: userId,
    token_hash: await sha256Hex(isoRaw),
    expires_at: new Date(Date.now() + 60_000).toISOString()
  });

  const isoFirst = await consumeOneTimeLoginToken(env, isoRaw);
  assert.equal(isoFirst, userId);
});
