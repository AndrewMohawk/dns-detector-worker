#!/usr/bin/env node

import { createHash, pbkdf2Sync, randomBytes } from "node:crypto";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import process from "node:process";
import readline from "node:readline";
import { spawn } from "node:child_process";

const ROOT = process.cwd();
const WRANGLER_TOML_PATH = path.join(ROOT, "wrangler.toml");
const SCHEMA_PATH = path.join(ROOT, "schema.sql");
const WRANGLER_BIN_PATH = path.join(ROOT, "node_modules", "wrangler", "bin", "wrangler.js");

const PBKDF2_ITERATIONS = 100_000;
const KEY_BYTES = 32;
const BOOTSTRAP_LOGIN_TTL_HOURS = 1;

const DOMAIN_REGEX = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function step(title) {
  process.stdout.write(`\n==> ${title}\n`);
}

async function resolveWranglerCommand() {
  const npxCmd = process.platform === "win32" ? "npx.cmd" : "npx";
  return {
    cmd: npxCmd,
    prefixArgs: ["-y", "node@20", WRANGLER_BIN_PATH]
  };
}

async function ensureLatestWranglerInstalled() {
  const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
  step("Ensuring wrangler@latest is installed");
  await runCommand(npmCmd, ["install", "--no-save", "wrangler@latest"]);
}

function runCommand(cmd, args, options = {}) {
  const { printOutput = true } = options;

  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd: ROOT,
      env: process.env
    });

    let combined = "";

    child.stdout.on("data", (chunk) => {
      const text = String(chunk);
      combined += text;
      if (printOutput) {
        process.stdout.write(text);
      }
    });

    child.stderr.on("data", (chunk) => {
      const text = String(chunk);
      combined += text;
      if (printOutput) {
        process.stderr.write(text);
      }
    });

    child.on("error", (error) => {
      reject(error);
    });

    child.on("close", (code) => {
      if (code === 0) {
        resolve({ output: combined });
        return;
      }
      const error = new Error(`Command failed (${cmd} ${args.join(" ")}) with exit code ${code}`);
      error.output = combined;
      reject(error);
    });
  });
}

function askQuestion(rl, promptText) {
  return new Promise((resolve) => {
    rl.question(promptText, (answer) => resolve(answer));
  });
}

async function questionHidden(promptText) {
  if (process.platform !== "win32") {
    const escapedPrompt = promptText.replace(/'/g, "'\\''");
    const script = `printf '%s' '${escapedPrompt}' > /dev/tty; IFS= read -r -s __dnsdetector_secret < /dev/tty; printf '\\n' > /dev/tty; printf '%s' "$__dnsdetector_secret"`;
    try {
      const result = await runCommand("bash", ["-lc", script], { printOutput: false });
      return result.output;
    } catch {
      // Fall back to readline below.
    }
  }

  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });
  try {
    return await askQuestion(rl, promptText);
  } finally {
    rl.close();
  }
}

function errorText(error) {
  if (error instanceof Error) {
    const output = typeof error.output === "string" ? error.output : "";
    return `${error.message}\n${output}`;
  }
  return String(error);
}

function isLikelyAuthError(error) {
  const text = errorText(error).toLowerCase();
  return (
    text.includes("not logged in") ||
    text.includes("not authenticated") ||
    text.includes("authorization") ||
    text.includes("oauth") ||
    text.includes("forbidden") ||
    text.includes("unauthorized")
  );
}

async function runWrangler(wrangler, wranglerArgs, args, options) {
  try {
    return await runCommand(wrangler.cmd, wranglerArgs(...args), options);
  } catch (error) {
    if (!isLikelyAuthError(error)) {
      throw error;
    }

    step("Cloudflare auth required - starting wrangler login");
    await runCommand(wrangler.cmd, wranglerArgs("login"));
    step("Retrying previous command");
    return runCommand(wrangler.cmd, wranglerArgs(...args), options);
  }
}

function tomlValue(content, key) {
  const regex = new RegExp(`^${key}\\s*=\\s*"([^"]*)"`, "m");
  const match = content.match(regex);
  return match ? match[1] : null;
}

function replaceTomlLine(content, key, value) {
  const escapedValue = value.replace(/"/g, '\\"');
  const replacement = `${key} = "${escapedValue}"`;
  const regex = new RegExp(`^${key}\\s*=\\s*"[^"]*"`, "m");
  if (!regex.test(content)) {
    throw new Error(`Missing '${key}' line in wrangler.toml`);
  }
  return content.replace(regex, replacement);
}

function normalizeWorkerName(value) {
  const cleaned = value.trim().toLowerCase();
  if (!/^[a-z0-9-]{1,63}$/.test(cleaned)) {
    throw new Error("Worker name must match /^[a-z0-9-]{1,63}$/");
  }
  return cleaned;
}

function normalizeDbName(value) {
  const cleaned = value.trim().toLowerCase();
  if (!/^[a-z0-9_\-]{1,64}$/.test(cleaned)) {
    throw new Error("D1 database name must match /^[a-z0-9_-]{1,64}$/");
  }
  return cleaned;
}

function normalizeDomain(value) {
  const cleaned = value.trim().toLowerCase().replace(/\.+$/, "");
  if (!DOMAIN_REGEX.test(cleaned)) {
    throw new Error(`Invalid domain: ${value}`);
  }
  return cleaned;
}

function parseCsvDomains(csv) {
  if (!csv.trim()) {
    return [];
  }

  const out = [];
  for (const raw of csv.split(",")) {
    const item = raw.trim();
    if (!item) {
      continue;
    }
    out.push(normalizeDomain(item));
  }
  return Array.from(new Set(out));
}

function sqlEscape(value) {
  return value.replace(/'/g, "''");
}

function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, KEY_BYTES, "sha256");
  return {
    saltB64: salt.toString("base64"),
    hashB64: hash.toString("base64")
  };
}

function sha256Hex(value) {
  return createHash("sha256").update(value).digest("hex");
}

function parseDatabaseId(output) {
  const patterns = [
    /database_id\s*=\s*"([^"]+)"/,
    /"database_id"\s*:\s*"([^"]+)"/,
    /Database ID:\s*([a-f0-9-]+)/i
  ];

  for (const pattern of patterns) {
    const match = output.match(pattern);
    if (match) {
      return match[1];
    }
  }

  throw new Error("Unable to parse D1 database_id from wrangler output");
}

function parseWorkersUrl(output) {
  const matches = [...output.matchAll(/https:\/\/[a-z0-9.-]+\.workers\.dev/gi)].map((match) => match[0]);
  if (matches.length === 0) {
    return null;
  }
  return matches[matches.length - 1];
}

async function askYesNo(rl, promptText, defaultYes) {
  while (true) {
    const suffix = defaultYes ? "[Y/n]" : "[y/N]";
    const answer = (await askQuestion(rl, `${promptText} ${suffix}: `)).trim().toLowerCase();
    if (!answer) {
      return defaultYes;
    }
    if (answer === "y" || answer === "yes") {
      return true;
    }
    if (answer === "n" || answer === "no") {
      return false;
    }
    process.stdout.write("Please answer y or n.\n");
  }
}

async function promptForPassword(existingOptional) {
  if (existingOptional) {
    const shouldUpdate = existingOptional.updatePassword;
    if (!shouldUpdate) {
      return null;
    }
  }

  while (true) {
    const promptText = existingOptional?.allowBlankToKeep ? "Admin password (leave blank to keep current): " : "Admin password: ";
    const adminPassword = await questionHidden(promptText);

    if (existingOptional?.allowBlankToKeep && adminPassword.length === 0) {
      return null;
    }

    if (adminPassword.length === 0) {
      process.stdout.write("Password cannot be empty.\n");
      continue;
    }

    const confirm = await questionHidden("Confirm password: ");
    if (confirm !== adminPassword) {
      process.stdout.write("Passwords did not match. Try again.\n");
      continue;
    }

    return adminPassword;
  }
}

async function main() {
  const forceReset = process.argv.includes("--reset");

  await ensureLatestWranglerInstalled();
  const wrangler = await resolveWranglerCommand();

  const wranglerToml = await fs.readFile(WRANGLER_TOML_PATH, "utf8");
  const currentWorkerName = tomlValue(wranglerToml, "name") || "dns-detector";
  const currentDbName = tomlValue(wranglerToml, "database_name") || "dns_detector";
  const currentDbId = tomlValue(wranglerToml, "database_id") || "";
  const hasExistingDbConfig = currentDbId && currentDbId !== "REPLACE_WITH_D1_DATABASE_ID";

  process.stdout.write("DNSDetector deploy wizard\n");
  process.stdout.write("This will use wrangler@latest, create/configure D1, seed admin settings, deploy, and print your URL.\n");
  process.stdout.write("If Cloudflare auth is needed, it will automatically run wrangler login and continue.\n");
  if (forceReset) {
    process.stdout.write("Reset mode requested via --reset.\n");
  }
  process.stdout.write("\n");

  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });

  const workerNameInput = (await askQuestion(rl, `Worker name [${currentWorkerName}]: `)).trim() || currentWorkerName;
  const workerName = normalizeWorkerName(workerNameInput);

  let reuseExistingDb = false;
  if (hasExistingDbConfig) {
    reuseExistingDb = await askYesNo(rl, `Reuse existing D1 database '${currentDbName}'?`, true);
  }

  let resetExistingData = false;
  if (hasExistingDbConfig && reuseExistingDb) {
    resetExistingData = forceReset ? true : await askYesNo(rl, "Completely reset existing data?", false);
  }

  const randomSuffix = Math.random().toString(36).slice(2, 8);
  const suggestedDb = `${currentDbName}_${randomSuffix}`.slice(0, 64);
  const dbPromptDefault = reuseExistingDb ? currentDbName : suggestedDb;
  const dbNameInput = (await askQuestion(rl, `D1 database name [${dbPromptDefault}]: `)).trim() || dbPromptDefault;
  const dbName = normalizeDbName(dbNameInput);

  const usingExistingDeploymentDefaults = hasExistingDbConfig && reuseExistingDb && dbName === currentDbName && !resetExistingData;
  const updatePassword = usingExistingDeploymentDefaults ? await askYesNo(rl, "Update admin password now?", false) : true;
  const updateSeedValues = usingExistingDeploymentDefaults
    ? await askYesNo(rl, "Update initial domains/global webhooks now?", false)
    : true;

  rl.close();

  const adminPassword = await promptForPassword({
    updatePassword,
    allowBlankToKeep: false
  });

  let domains = [];
  let slackWebhook = null;
  let genericWebhook = null;
  if (updateSeedValues) {
    const rlSeed = readline.createInterface({
      input: process.stdin,
      output: process.stdout
    });
    const domainsCsv = await askQuestion(rlSeed, "Initial domains (comma-separated, optional): ");
    domains = parseCsvDomains(domainsCsv);
    slackWebhook = (await askQuestion(rlSeed, "Global Slack webhook (optional): ")).trim();
    genericWebhook = (await askQuestion(rlSeed, "Global webhook URL (optional): ")).trim();
    rlSeed.close();
  }

  const wranglerArgs = (...args) => [...wrangler.prefixArgs, ...args];

  let databaseId = currentDbId;
  const shouldCreateDb = !reuseExistingDb || dbName !== currentDbName || !hasExistingDbConfig;
  if (shouldCreateDb) {
    step(`Creating D1 database '${dbName}'`);
    try {
      const createDbResult = await runWrangler(wrangler, wranglerArgs, ["d1", "create", dbName]);
      databaseId = parseDatabaseId(createDbResult.output);
    } catch (error) {
      process.stderr.write(`\nUnable to create D1 database '${dbName}'.\n`);
      process.stderr.write("If it already exists, rerun deploy and choose to reuse it.\n");
      throw error;
    }
  } else {
    step(`Using existing D1 database '${dbName}'`);
  }

  step("Updating wrangler.toml");
  let nextToml = wranglerToml;
  nextToml = replaceTomlLine(nextToml, "name", workerName);
  nextToml = replaceTomlLine(nextToml, "database_name", dbName);
  nextToml = replaceTomlLine(nextToml, "database_id", databaseId);
  await fs.writeFile(WRANGLER_TOML_PATH, nextToml);

  step("Applying database schema");
  await runWrangler(wrangler, wranglerArgs, ["d1", "execute", dbName, "--remote", "--file", SCHEMA_PATH]);

  const sqlStatements = [];
  if (resetExistingData) {
    sqlStatements.push(
      "DELETE FROM alert_events;",
      "DELETE FROM change_events;",
      "DELETE FROM checks;",
      "DELETE FROM domains;",
      "DELETE FROM sessions;",
      "DELETE FROM users;",
      "DELETE FROM settings;"
    );
  }

  if (adminPassword) {
    const { saltB64, hashB64 } = hashPassword(adminPassword);
    sqlStatements.push(
      `UPDATE users SET password_salt = '${sqlEscape(saltB64)}', password_hash = '${sqlEscape(hashB64)}' WHERE id = (SELECT id FROM users ORDER BY id ASC LIMIT 1);`,
      `INSERT INTO users(password_salt, password_hash) SELECT '${sqlEscape(saltB64)}', '${sqlEscape(hashB64)}' WHERE NOT EXISTS (SELECT 1 FROM users);`
    );
  }

  if (slackWebhook !== null) {
    sqlStatements.push(
      `INSERT INTO settings(key, value) VALUES('global_slack_webhook', '${sqlEscape(slackWebhook)}') ON CONFLICT(key) DO UPDATE SET value = excluded.value;`
    );
  }

  if (genericWebhook !== null) {
    sqlStatements.push(
      `INSERT INTO settings(key, value) VALUES('global_webhook_url', '${sqlEscape(genericWebhook)}') ON CONFLICT(key) DO UPDATE SET value = excluded.value;`
    );
  }

  for (const domain of domains) {
    sqlStatements.push(
      `INSERT INTO domains(domain, enabled, created_at, updated_at) VALUES('${sqlEscape(domain)}', 1, datetime('now'), datetime('now')) ON CONFLICT(domain) DO NOTHING;`
    );
  }

  const bootstrapLoginToken = randomBytes(32).toString("base64url");
  const bootstrapLoginTokenHash = sha256Hex(bootstrapLoginToken);
  sqlStatements.push(
    "DELETE FROM sessions WHERE expires_at <= datetime('now');",
    `INSERT INTO sessions(user_id, token_hash, expires_at) SELECT id, '${sqlEscape(
      bootstrapLoginTokenHash
    )}', datetime('now', '+${BOOTSTRAP_LOGIN_TTL_HOURS} hours') FROM users ORDER BY id ASC LIMIT 1;`
  );

  step("Seeding admin/settings and issuing one-time login token");
  const seedFile = path.join(os.tmpdir(), `dnsdetector-seed-${Date.now()}.sql`);
  await fs.writeFile(seedFile, `${sqlStatements.join("\n")}\n`);
  try {
    await runWrangler(wrangler, wranglerArgs, ["d1", "execute", dbName, "--remote", "--file", seedFile]);
  } finally {
    await fs.rm(seedFile, { force: true });
  }

  step("Deploying Worker");
  const deployResult = await runWrangler(wrangler, wranglerArgs, ["deploy"]);
  const workersUrl = parseWorkersUrl(deployResult.output);

  process.stdout.write("\nDone. DNSDetector is deployed.\n");
  if (workersUrl) {
    process.stdout.write(`Worker URL: ${workersUrl}\n`);
    const oneTimeLoginUrl = new URL(workersUrl);
    oneTimeLoginUrl.searchParams.set("login_token", bootstrapLoginToken);
    process.stdout.write(
      `Direct login URL (one-time, expires in ${BOOTSTRAP_LOGIN_TTL_HOURS} hour): ${oneTimeLoginUrl.toString()}\n`
    );
  } else {
    process.stdout.write("Worker URL: not detected in CLI output (open Cloudflare dashboard to copy URL).\n");
    process.stdout.write(
      `One-time login token: ${bootstrapLoginToken} (append as ?login_token=<token> to your worker URL within ${BOOTSTRAP_LOGIN_TTL_HOURS} hour)\n`
    );
  }

  process.stdout.write(`D1 database: ${dbName}\n`);
  if (adminPassword) {
    process.stdout.write("Admin password updated from this run.\n\n");
  } else {
    process.stdout.write("Admin password unchanged; use your existing password.\n\n");
  }

  process.stdout.write("Custom domain route example (Cloudflare Dashboard):\n");
  process.stdout.write("1. Open Workers & Pages -> your worker -> Settings -> Triggers -> Add Route.\n");
  process.stdout.write("2. Select your zone (for example: mydomain.co).\n");
  process.stdout.write("3. Route pattern examples:\n");
  process.stdout.write("   - mydomain.co/qr/*  (only QR paths to this worker)\n");
  process.stdout.write("   - mydomain.co/*     (all paths to this worker)\n");
  process.stdout.write("4. Save. Then requests like https://mydomain.co/qr/12334235344 hit this worker.\n");
}

main().catch((error) => {
  process.stderr.write(`\nDeployment failed: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
