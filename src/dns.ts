import { connect } from "cloudflare:sockets";
import { buildDnsQuery, DNS_TYPE_TO_CODE, getAllKnownRecordTypes, getTypeCode, normalizeRecordValue, parseDnsResponse } from "./dns-protocol";
import { DnsTcpFramedReader, frameDnsTcpPayload } from "./dns-tcp";
export { diffSnapshots, hashSnapshot, summarizeDiff } from "./dns-snapshot";
import type { DomainSnapshot, Env } from "./types";
import { nowIso } from "./utils";

const SNAPSHOT_SCHEMA_VERSION = 3;
const DEFAULT_RECORD_TYPES = getAllKnownRecordTypes().filter((type) => type !== "HTTPS" && type !== "SOA");
const DNSSEC_SOFT_FAIL_TYPES = new Set(["RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "DNSKEY", "DS", "CDS", "CDNSKEY"]);

interface DnsJsonAnswer {
  data: string;
  type: number;
}

interface DnsJsonResponse {
  Status: number;
  Answer?: DnsJsonAnswer[];
}

interface TcpSocket {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  close: () => void;
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string, onTimeout?: () => void): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) {
        return;
      }
      settled = true;
      try {
        onTimeout?.();
      } catch {
        // Ignore cleanup errors; prefer surfacing the timeout.
      }
      reject(new Error(`${label} timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    promise.then(
      (value) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        resolve(value);
      },
      (error) => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        reject(error);
      }
    );
  });
}

function toPositiveInt(value: string | undefined, fallback: number): number {
  if (!value) {
    return fallback;
  }
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function shuffled<T>(items: T[]): T[] {
  const out = items.slice();
  for (let i = out.length - 1; i > 0; i -= 1) {
    const rand = crypto.getRandomValues(new Uint32Array(1))[0];
    const j = rand % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

function isRecoverableTcpStreamError(error: unknown): boolean {
  const message = String(error).toLowerCase();
  return (
    message.includes("stream was cancelled") ||
    message.includes("stream was canceled") ||
    message.includes("dns tcp stream closed") ||
    message.includes("connection reset") ||
    message.includes("timed out")
  );
}

function isSoftAuthoritativeRcodeFailure(type: string, error: unknown): boolean {
  const message = String(error);
  return message.includes("rcode=2") && DNSSEC_SOFT_FAIL_TYPES.has(type);
}

function parseDnsTypeResponse(type: string, typeCode: number, response: Uint8Array): string[] {
  try {
    // RCODE 4/5 means NOTIMP/REFUSED. Treat as empty for unsupported record types.
    return parseDnsResponse(response, typeCode, [4, 5]);
  } catch (error) {
    if (isSoftAuthoritativeRcodeFailure(type, error)) {
      return [];
    }
    throw error;
  }
}

function readPacketId(packet: Uint8Array): number {
  if (packet.length < 2) {
    throw new Error("DNS response packet too short (missing ID)");
  }
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  return view.getUint16(0);
}

async function queryDnsOverTcpBatch(env: Env, serverIp: string, domain: string, types: string[]): Promise<Record<string, string[]>> {
  const perQueryTimeoutMs = toPositiveInt(env.AUTHORITATIVE_PER_QUERY_TIMEOUT_MS, 4000);
  const baseDelayMs = toPositiveInt(env.AUTHORITATIVE_QUERY_DELAY_MS, 50);
  const jitterMs = Math.floor(baseDelayMs / 2);

  const socket: TcpSocket = connect({
    hostname: serverIp,
    port: 53
  });

  const reader = new DnsTcpFramedReader(socket.readable);
  const writer = socket.writable.getWriter();

  try {
    const records: Record<string, string[]> = {};
    for (let i = 0; i < types.length; i += 1) {
      const type = types[i];
      const typeCode = getTypeCode(type);
      const queryId = crypto.getRandomValues(new Uint16Array(1))[0];
      const dnsPayload = buildDnsQuery(domain, typeCode, queryId, { recursionDesired: false });

      await writer.write(frameDnsTcpPayload(dnsPayload));
      const response = await withTimeout(
        reader.readFrame(),
        perQueryTimeoutMs,
        `Authoritative DNS response ${domain} ${type} from ${serverIp}`,
        () => socket.close()
      );

      const responseId = readPacketId(response);
      if (responseId !== queryId) {
        throw new Error(`DNS transaction ID mismatch (expected ${queryId}, got ${responseId})`);
      }

      records[type] = parseDnsTypeResponse(type, typeCode, response);

      if (baseDelayMs > 0 && i < types.length - 1) {
        const jitter = jitterMs > 0 ? crypto.getRandomValues(new Uint32Array(1))[0] % (jitterMs + 1) : 0;
        await sleep(baseDelayMs + jitter);
      }
    }
    return records;
  } finally {
    writer.releaseLock();
    reader.release();
    socket.close();
  }
}

async function queryDnsOverTcpSingle(env: Env, serverIp: string, domain: string, type: string): Promise<string[]> {
  const perQueryTimeoutMs = toPositiveInt(env.AUTHORITATIVE_PER_QUERY_TIMEOUT_MS, 4000);
  const socket: TcpSocket = connect({
    hostname: serverIp,
    port: 53
  });
  const reader = new DnsTcpFramedReader(socket.readable);
  const writer = socket.writable.getWriter();

  try {
    const typeCode = getTypeCode(type);
    const queryId = crypto.getRandomValues(new Uint16Array(1))[0];
    const dnsPayload = buildDnsQuery(domain, typeCode, queryId, { recursionDesired: false });
    await writer.write(frameDnsTcpPayload(dnsPayload));

    const response = await withTimeout(
      reader.readFrame(),
      perQueryTimeoutMs,
      `Authoritative DNS response ${domain} ${type} from ${serverIp}`,
      () => socket.close()
    );
    const responseId = readPacketId(response);
    if (responseId !== queryId) {
      throw new Error(`DNS transaction ID mismatch (expected ${queryId}, got ${responseId})`);
    }

    return parseDnsTypeResponse(type, typeCode, response);
  } finally {
    writer.releaseLock();
    reader.release();
    socket.close();
  }
}

async function queryDnsOverTcpPerType(env: Env, serverIp: string, domain: string, types: string[]): Promise<Record<string, string[]>> {
  const baseDelayMs = toPositiveInt(env.AUTHORITATIVE_QUERY_DELAY_MS, 50);
  const jitterMs = Math.floor(baseDelayMs / 2);
  const records: Record<string, string[]> = {};

  for (let i = 0; i < types.length; i += 1) {
    const type = types[i];
    records[type] = await queryDnsOverTcpSingle(env, serverIp, domain, type);
    if (baseDelayMs > 0 && i < types.length - 1) {
      const jitter = jitterMs > 0 ? crypto.getRandomValues(new Uint32Array(1))[0] % (jitterMs + 1) : 0;
      await sleep(baseDelayMs + jitter);
    }
  }

  return records;
}

async function queryDoh(env: Env, name: string, type: string): Promise<DnsJsonAnswer[]> {
  const baseUrl = env.RECURSIVE_DOH_URL || "https://cloudflare-dns.com/dns-query";
  const url = new URL(baseUrl);
  url.searchParams.set("name", name);
  url.searchParams.set("type", type);
  url.searchParams.set("cd", "1");
  url.searchParams.set("_", crypto.randomUUID());

  const dohTimeoutMs = toPositiveInt(env.DOH_TIMEOUT_MS, 5000);
  const controller = new AbortController();
  const response = await withTimeout(
    fetch(url.toString(), {
      headers: {
        accept: "application/dns-json",
        "cache-control": "no-store"
      },
      signal: controller.signal
    }),
    dohTimeoutMs,
    `DoH lookup ${name}/${type}`,
    () => controller.abort()
  );

  if (!response.ok) {
    throw new Error(`DoH lookup failed for ${name}/${type}: HTTP ${response.status}`);
  }

  const payload = (await response.json()) as DnsJsonResponse;
  if (payload.Status === 4 || payload.Status === 5) {
    return [];
  }
  if (payload.Status === 2 && DNSSEC_SOFT_FAIL_TYPES.has(type)) {
    // Some recursive resolvers SERVFAIL these DNSSEC-focused types intermittently.
    // Treat as empty so fallback remains usable.
    return [];
  }
  if (payload.Status !== 0 && payload.Status !== 3) {
    throw new Error(`DoH lookup failed for ${name}/${type}: status ${payload.Status}`);
  }

  return payload.Answer || [];
}

export async function discoverAuthoritativeNameservers(env: Env, domain: string): Promise<string[]> {
  const answers = await queryDoh(env, domain, "NS");
  const nameservers = answers
    .map((answer) => answer.data.toLowerCase().replace(/\.+$/, ""))
    .filter(Boolean);

  return Array.from(new Set(nameservers)).sort();
}

async function resolveNameserverIps(env: Env, nameserver: string): Promise<string[]> {
  const [aResult, aaaaResult] = await Promise.allSettled([queryDoh(env, nameserver, "A"), queryDoh(env, nameserver, "AAAA")]);
  const aAnswers = aResult.status === "fulfilled" ? aResult.value : [];
  const aaaaAnswers = aaaaResult.status === "fulfilled" ? aaaaResult.value : [];
  const ips = [...aAnswers.map((v) => v.data), ...aaaaAnswers.map((v) => v.data)];
  return Array.from(new Set(ips));
}

function parseRecordTypesCsv(value?: string | null): string[] | null {
  if (!value) {
    return null;
  }
  const configured = value
    .split(",")
    .map((v) => v.trim().toUpperCase())
    .filter(Boolean);
  if (configured.length === 0) {
    return null;
  }
  if (configured.some((type) => type === "ANY" || type === "ALL")) {
    return ["ANY"];
  }
  const filtered = configured.filter((type) => DNS_TYPE_TO_CODE[type]);
  return filtered.length > 0 ? filtered : null;
}

export function getRecordTypes(env: Env, overrideCsv?: string | null): string[] {
  const override = parseRecordTypesCsv(overrideCsv);
  if (override && override.length > 0) {
    return override;
  }

  const fromEnv = parseRecordTypesCsv(env.CHECK_RECORD_TYPES);
  if (fromEnv && fromEnv.length > 0) {
    if (fromEnv.length === 1 && fromEnv[0] === "ANY") {
      return DEFAULT_RECORD_TYPES;
    }
    return fromEnv;
  }

  return DEFAULT_RECORD_TYPES;
}

export async function queryAuthoritativeRecords(
  env: Env,
  domain: string,
  nameservers: string[],
  types: string[]
): Promise<{ records: Record<string, string[]>; warnings: string[] }> {
  const targetTypes = types.includes("ANY") ? getAllKnownRecordTypes() : types.filter((type) => type !== "ANY");
  const failureSamples: string[] = [];
  const warnings: string[] = [];

  for (const nameserver of shuffled(nameservers).slice(0, 3)) {
    let ips: string[] = [];
    try {
      ips = await withTimeout(resolveNameserverIps(env, nameserver), 6000, `Resolve ${nameserver}`);
    } catch (error) {
      if (failureSamples.length < 6) {
        failureSamples.push(`Nameserver ${nameserver} resolution failed: ${String(error)}`);
      }
      continue;
    }

    if (ips.length === 0) {
      if (failureSamples.length < 6) {
        failureSamples.push(`Nameserver ${nameserver} returned no IP addresses`);
      }
      continue;
    }

    for (const ip of shuffled(ips).slice(0, 2)) {
      try {
        const records = await withTimeout(
          queryDnsOverTcpBatch(env, ip, domain, targetTypes),
          25000,
          `Query ${domain} via ${nameserver}`
        );
        return { records, warnings };
      } catch (batchError) {
        if (isRecoverableTcpStreamError(batchError)) {
          try {
            const records = await withTimeout(
              queryDnsOverTcpPerType(env, ip, domain, targetTypes),
              45000,
              `Retry per-type query ${domain} via ${nameserver}`
            );
            warnings.push(`Authoritative stream was unstable on ${nameserver} (${ip}); per-type retry succeeded.`);
            return { records, warnings };
          } catch (singleError) {
            if (failureSamples.length < 6) {
              failureSamples.push(
                `Failed ${domain} on ${nameserver} (${ip}) batch=${String(batchError)} per-type=${String(singleError)}`
              );
            }
            await sleep(200 + (crypto.getRandomValues(new Uint32Array(1))[0] % 401));
            continue;
          }
        }

        if (failureSamples.length < 6) {
          failureSamples.push(`Failed ${domain} on ${nameserver} (${ip}): ${String(batchError)}`);
        }
        // Brief backoff to reduce the chance we immediately trigger DNS RRL on retries.
        await sleep(200 + (crypto.getRandomValues(new Uint32Array(1))[0] % 401));
      }
    }
  }

  const sample = failureSamples[0] ? ` ${failureSamples[0]}` : "";
  throw new Error(`No successful authoritative DNS answers for ${domain}.${sample}`);
}

async function queryRecursiveRecords(env: Env, domain: string, types: string[]): Promise<{ records: Record<string, string[]>; warnings: string[] }> {
  const targetTypes = types.includes("ANY") ? getAllKnownRecordTypes() : types.filter((type) => type !== "ANY");
  const records: Record<string, string[]> = {};

  for (const type of targetTypes) {
    const answers = await withTimeout(queryDoh(env, domain, type), 5000, `Fallback recursive ${domain} ${type}`);
    const normalized = answers
      .filter((answer) => answer.type === getTypeCode(type))
      .map((answer) => normalizeRecordValue(type, answer.data));
    records[type] = Array.from(new Set(normalized)).sort();
  }

  return { records, warnings: [] };
}

export async function buildSnapshot(
  env: Env,
  domain: string,
  recordTypesOverride?: string | null
): Promise<{ snapshot: DomainSnapshot; warnings: string[] }> {
  const nameservers = await withTimeout(discoverAuthoritativeNameservers(env, domain), 8000, `Discover NS for ${domain}`);
  if (nameservers.length === 0) {
    throw new Error(`No authoritative nameservers found for ${domain}`);
  }

  const types = getRecordTypes(env, recordTypesOverride);
  const warnings: string[] = [];
  let records: Record<string, string[]>;

  try {
    const authoritative = await queryAuthoritativeRecords(env, domain, nameservers, types);
    records = authoritative.records;
    warnings.push(...authoritative.warnings);
  } catch (authoritativeError) {
    try {
      const fallback = await queryRecursiveRecords(env, domain, types);
      records = fallback.records;
      warnings.push(...fallback.warnings);
      warnings.unshift(`Authoritative lookup failed for ${domain}; using recursive fallback: ${String(authoritativeError)}`);
    } catch (recursiveError) {
      throw new Error(
        `Authoritative lookup failed for ${domain}: ${String(authoritativeError)} | Fallback recursive lookup failed for ${domain}: ${String(
          recursiveError
        )}`
      );
    }
  }

  const snapshot: DomainSnapshot = {
    domain,
    nameservers,
    records,
    checkedAt: nowIso(),
    schemaVersion: SNAPSHOT_SCHEMA_VERSION
  };

  return { snapshot, warnings };
}
