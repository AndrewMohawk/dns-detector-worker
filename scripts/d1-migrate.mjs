#!/usr/bin/env node

import { promises as fs } from "node:fs";
import path from "node:path";
import process from "node:process";
import { spawn } from "node:child_process";

const ROOT = process.cwd();
const WRANGLER_TOML_PATH = path.join(ROOT, "wrangler.toml");
const SCHEMA_PATH = path.join(ROOT, "schema.sql");
const WRANGLER_BIN_PATH = path.join(ROOT, "node_modules", "wrangler", "bin", "wrangler.js");

function parseTomlValue(content, key) {
  const regex = new RegExp(`^${key}\\s*=\\s*"([^"]*)"`, "m");
  const match = content.match(regex);
  return match ? match[1] : null;
}

function runCommand(cmd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd: ROOT,
      env: process.env,
      stdio: "inherit"
    });

    child.on("error", reject);
    child.on("close", (code) => {
      if (code === 0) {
        resolve();
        return;
      }
      reject(new Error(`Command failed (${cmd} ${args.join(" ")}) with exit code ${code}`));
    });
  });
}

async function resolveWranglerCommand() {
  return {
    cmd: process.execPath,
    prefixArgs: [WRANGLER_BIN_PATH]
  };
}

async function main() {
  const mode = process.argv.includes("--remote") ? "--remote" : "--local";

  const wranglerToml = await fs.readFile(WRANGLER_TOML_PATH, "utf8");
  const dbName = parseTomlValue(wranglerToml, "database_name");
  if (!dbName) {
    throw new Error("Could not find database_name in wrangler.toml");
  }

  const wrangler = await resolveWranglerCommand();
  await runCommand(wrangler.cmd, [...wrangler.prefixArgs, "d1", "execute", dbName, mode, "--file", SCHEMA_PATH]);
}

main().catch((error) => {
  process.stderr.write(`Migration failed: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
