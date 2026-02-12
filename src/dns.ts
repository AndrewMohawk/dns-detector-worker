import { connect } from "cloudflare:sockets";
import { buildDnsQuery, DNS_TYPE_TO_CODE, getAllKnownRecordTypes, getTypeCode, normalizeRecordValue, parseDnsResponse } from "./dns-protocol";
import { DnsTcpFramedReader, frameDnsTcpPayload } from "./dns-tcp";
export { diffSnapshots, hashSnapshot, summarizeDiff } from "./dns-snapshot";
import type { DomainSnapshot, Env } from "./types";
import { nowIso } from "./utils";

const SNAPSHOT_SCHEMA_VERSION = 3;
const DEFAULT_RECORD_TYPES = ["ANY"];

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

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  const timeout = new Promise<T>((_, reject) => {
    setTimeout(() => reject(new Error(`${label} timed out after ${timeoutMs}ms`)), timeoutMs);
  });
  return Promise.race([promise, timeout]);
}

function readPacketId(packet: Uint8Array): number {
  if (packet.length < 2) {
    throw new Error("DNS response packet too short (missing ID)");
  }
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  return view.getUint16(0);
}

async function queryDnsOverTcpBatch(serverIp: string, domain: string, types: string[]): Promise<Record<string, string[]>> {
  const socket: TcpSocket = connect({
    hostname: serverIp,
    port: 53
  });

  const reader = new DnsTcpFramedReader(socket.readable);
  const writer = socket.writable.getWriter();

  try {
    const records: Record<string, string[]> = {};
    for (const type of types) {
      const typeCode = getTypeCode(type);
      const queryId = crypto.getRandomValues(new Uint16Array(1))[0];
      const dnsPayload = buildDnsQuery(domain, typeCode, queryId, { recursionDesired: false });

      await writer.write(frameDnsTcpPayload(dnsPayload));
      const response = await reader.readFrame();

      const responseId = readPacketId(response);
      if (responseId !== queryId) {
        throw new Error(`DNS transaction ID mismatch (expected ${queryId}, got ${responseId})`);
      }

      records[type] = parseDnsResponse(response, typeCode);
    }
    return records;
  } finally {
    writer.releaseLock();
    reader.release();
    socket.close();
  }
}

async function queryDoh(env: Env, name: string, type: string): Promise<DnsJsonAnswer[]> {
  const baseUrl = env.RECURSIVE_DOH_URL || "https://cloudflare-dns.com/dns-query";
  const url = new URL(baseUrl);
  url.searchParams.set("name", name);
  url.searchParams.set("type", type);
  url.searchParams.set("cd", "1");
  url.searchParams.set("_", crypto.randomUUID());

  const response = await fetch(url.toString(), {
    headers: {
      accept: "application/dns-json",
      "cache-control": "no-store"
    }
  });

  if (!response.ok) {
    throw new Error(`DoH lookup failed for ${name}/${type}: HTTP ${response.status}`);
  }

  const payload = (await response.json()) as DnsJsonResponse;
  if (payload.Status === 4 || payload.Status === 5) {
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

export function getRecordTypes(env: Env): string[] {
  const configured = env.CHECK_RECORD_TYPES
    ?.split(",")
    .map((v) => v.trim().toUpperCase())
    .filter(Boolean);

  if (configured && configured.some((type) => type === "ANY" || type === "ALL")) {
    return ["ANY"];
  }

  const source = configured && configured.length > 0 ? configured : DEFAULT_RECORD_TYPES;
  if (source.some((type) => type === "ANY" || type === "ALL")) {
    return ["ANY"];
  }
  return source.filter((type) => DNS_TYPE_TO_CODE[type]);
}

export async function queryAuthoritativeRecords(
  env: Env,
  domain: string,
  nameservers: string[],
  types: string[]
): Promise<{ records: Record<string, string[]>; warnings: string[] }> {
  const targetTypes = types.includes("ANY") ? getAllKnownRecordTypes() : types.filter((type) => type !== "ANY");
  const failureSamples: string[] = [];

  for (const nameserver of nameservers.slice(0, 3)) {
    let ips: string[] = [];
    try {
      ips = await withTimeout(resolveNameserverIps(env, nameserver), 4000, `Resolve ${nameserver}`);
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

    for (const ip of ips.slice(0, 2)) {
      try {
        const records = await withTimeout(
          queryDnsOverTcpBatch(ip, domain, targetTypes),
          15000,
          `Query ${domain} via ${nameserver}`
        );
        return { records, warnings: [] };
      } catch (error) {
        if (failureSamples.length < 6) {
          failureSamples.push(`Failed ${domain} on ${nameserver} (${ip}): ${String(error)}`);
        }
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

export async function buildSnapshot(env: Env, domain: string): Promise<{ snapshot: DomainSnapshot; warnings: string[] }> {
  const nameservers = await withTimeout(discoverAuthoritativeNameservers(env, domain), 5000, `Discover NS for ${domain}`);
  if (nameservers.length === 0) {
    throw new Error(`No authoritative nameservers found for ${domain}`);
  }

  const types = getRecordTypes(env);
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

