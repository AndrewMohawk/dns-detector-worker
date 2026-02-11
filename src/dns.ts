import { connect } from "cloudflare:sockets";
import type { DomainSnapshot, Env, SnapshotDiff } from "./types";
import { nowIso, stableStringify } from "./utils";

const SNAPSHOT_SCHEMA_VERSION = 3;
const DEFAULT_RECORD_TYPES = ["ANY"];

const DNS_TYPE_TO_CODE: Record<string, number> = {
  A: 1,
  NS: 2,
  CNAME: 5,
  SOA: 6,
  PTR: 12,
  MX: 15,
  TXT: 16,
  AAAA: 28,
  LOC: 29,
  SRV: 33,
  NAPTR: 35,
  CERT: 37,
  DNAME: 39,
  DS: 43,
  SSHFP: 44,
  RRSIG: 46,
  NSEC: 47,
  DNSKEY: 48,
  NSEC3: 50,
  NSEC3PARAM: 51,
  TLSA: 52,
  CDS: 59,
  CDNSKEY: 60,
  SVCB: 64,
  HTTPS: 65,
  SPF: 99,
  URI: 256,
  CAA: 257,
  ANY: 255
};

const DNS_CODE_TO_TYPE = Object.fromEntries(
  Object.entries(DNS_TYPE_TO_CODE).map(([type, code]) => [code, type])
) as Record<number, string>;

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

function readUint16(buffer: Uint8Array, offset: number): number {
  return (buffer[offset] << 8) | buffer[offset + 1];
}

function readUint32(buffer: Uint8Array, offset: number): number {
  return (buffer[offset] * 2 ** 24) + (buffer[offset + 1] << 16) + (buffer[offset + 2] << 8) + buffer[offset + 3];
}

function encodeQName(name: string): Uint8Array {
  const labels = name.replace(/\.+$/, "").split(".").filter(Boolean);
  const bytes: number[] = [];
  for (const label of labels) {
    const encoded = new TextEncoder().encode(label);
    if (encoded.length > 63) {
      throw new Error(`DNS label too long in ${name}`);
    }
    bytes.push(encoded.length, ...encoded);
  }
  bytes.push(0);
  return new Uint8Array(bytes);
}

function decodeQName(buffer: Uint8Array, offset: number): { name: string; offset: number } {
  const labels: string[] = [];
  const decoder = new TextDecoder();
  let cursor = offset;
  let consumedOffset = offset;
  let jumped = false;

  for (let depth = 0; depth < 128; depth += 1) {
    const len = buffer[cursor];

    if ((len & 0xc0) === 0xc0) {
      const pointer = ((len & 0x3f) << 8) | buffer[cursor + 1];
      if (!jumped) {
        consumedOffset = cursor + 2;
      }
      cursor = pointer;
      jumped = true;
      continue;
    }

    if (len === 0) {
      if (!jumped) {
        consumedOffset = cursor + 1;
      }
      return {
        name: labels.join("."),
        offset: consumedOffset
      };
    }

    cursor += 1;
    labels.push(decoder.decode(buffer.slice(cursor, cursor + len)));
    cursor += len;
  }

  throw new Error("DNS name parse exceeded recursion depth");
}

function normalizeRecordValue(type: string, value: string): string {
  if (type === "TXT" || type === "SPF") {
    return value;
  }
  return value.toLowerCase().replace(/\.+$/, "");
}

function parseTxtStrings(buffer: Uint8Array, offset: number, length: number): string {
  const decoder = new TextDecoder();
  const values: string[] = [];
  let cursor = offset;
  const end = offset + length;

  while (cursor < end) {
    const partLen = buffer[cursor];
    cursor += 1;
    values.push(decoder.decode(buffer.slice(cursor, cursor + partLen)));
    cursor += partLen;
  }

  return values.join("");
}

function parseRdata(buffer: Uint8Array, rrType: number, offset: number, length: number): string {
  switch (rrType) {
    case 1:
      return `${buffer[offset]}.${buffer[offset + 1]}.${buffer[offset + 2]}.${buffer[offset + 3]}`;
    case 2:
    case 5:
    case 12:
    case 39:
      return decodeQName(buffer, offset).name;
    case 6: {
      const mname = decodeQName(buffer, offset);
      const rname = decodeQName(buffer, mname.offset);
      const serial = readUint32(buffer, rname.offset);
      const refresh = readUint32(buffer, rname.offset + 4);
      const retry = readUint32(buffer, rname.offset + 8);
      const expire = readUint32(buffer, rname.offset + 12);
      const minimum = readUint32(buffer, rname.offset + 16);
      return `${mname.name} ${rname.name} ${serial} ${refresh} ${retry} ${expire} ${minimum}`;
    }
    case 15: {
      const pref = readUint16(buffer, offset);
      const exchange = decodeQName(buffer, offset + 2);
      return `${pref} ${exchange.name}`;
    }
    case 16:
    case 99:
      return parseTxtStrings(buffer, offset, length);
    case 28: {
      const parts: string[] = [];
      for (let i = 0; i < 16; i += 2) {
        const part = ((buffer[offset + i] << 8) | buffer[offset + i + 1]).toString(16);
        parts.push(part);
      }
      return parts.join(":");
    }
    case 33: {
      const priority = readUint16(buffer, offset);
      const weight = readUint16(buffer, offset + 2);
      const port = readUint16(buffer, offset + 4);
      const target = decodeQName(buffer, offset + 6);
      return `${priority} ${weight} ${port} ${target.name}`;
    }
    case 35: {
      let cursor = offset;
      const order = readUint16(buffer, cursor);
      cursor += 2;
      const preference = readUint16(buffer, cursor);
      cursor += 2;

      const decoder = new TextDecoder();
      const flagsLen = buffer[cursor];
      cursor += 1;
      const flags = decoder.decode(buffer.slice(cursor, cursor + flagsLen));
      cursor += flagsLen;

      const servicesLen = buffer[cursor];
      cursor += 1;
      const services = decoder.decode(buffer.slice(cursor, cursor + servicesLen));
      cursor += servicesLen;

      const regexpLen = buffer[cursor];
      cursor += 1;
      const regexp = decoder.decode(buffer.slice(cursor, cursor + regexpLen));
      cursor += regexpLen;

      const replacement = decodeQName(buffer, cursor);
      return `${order} ${preference} ${flags} ${services} ${regexp} ${replacement.name}`;
    }
    case 43: {
      const keyTag = readUint16(buffer, offset);
      const algorithm = buffer[offset + 2];
      const digestType = buffer[offset + 3];
      const digest = Array.from(buffer.slice(offset + 4, offset + length))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      return `${keyTag} ${algorithm} ${digestType} ${digest}`;
    }
    case 48: {
      const flags = readUint16(buffer, offset);
      const protocol = buffer[offset + 2];
      const algorithm = buffer[offset + 3];
      const key = btoa(String.fromCharCode(...buffer.slice(offset + 4, offset + length)));
      return `${flags} ${protocol} ${algorithm} ${key}`;
    }
    case 257: {
      const flags = buffer[offset];
      const tagLen = buffer[offset + 1];
      const decoder = new TextDecoder();
      const tag = decoder.decode(buffer.slice(offset + 2, offset + 2 + tagLen));
      const value = decoder.decode(buffer.slice(offset + 2 + tagLen, offset + length));
      return `${flags} ${tag} ${value}`;
    }
    default:
      return Array.from(buffer.slice(offset, offset + length))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
  }
}

function buildDnsQuery(domain: string, typeCode: number, id: number): Uint8Array {
  const qName = encodeQName(domain);
  const packet = new Uint8Array(12 + qName.length + 4);
  const view = new DataView(packet.buffer);

  view.setUint16(0, id);
  view.setUint16(2, 0x0100);
  view.setUint16(4, 1);
  view.setUint16(6, 0);
  view.setUint16(8, 0);
  view.setUint16(10, 0);

  packet.set(qName, 12);
  view.setUint16(12 + qName.length, typeCode);
  view.setUint16(12 + qName.length + 2, 1);

  return packet;
}

async function readDnsTcpResponse(socket: TcpSocket): Promise<Uint8Array> {
  const reader = socket.readable.getReader();
  const chunks: Uint8Array[] = [];
  let totalLength = 0;

  try {
    let expectedPayloadLength = -1;

    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      if (!value) {
        continue;
      }

      chunks.push(value);
      totalLength += value.length;

      if (expectedPayloadLength === -1 && totalLength >= 2) {
        const merged = mergeChunks(chunks, totalLength);
        expectedPayloadLength = readUint16(merged, 0);
      }

      if (expectedPayloadLength >= 0 && totalLength >= expectedPayloadLength + 2) {
        break;
      }
    }

    const merged = mergeChunks(chunks, totalLength);
    if (merged.length < 2) {
      throw new Error("DNS TCP response was too short");
    }

    const payloadLength = readUint16(merged, 0);
    if (merged.length < payloadLength + 2) {
      throw new Error("DNS TCP response was truncated");
    }

    return merged.slice(2, 2 + payloadLength);
  } finally {
    reader.releaseLock();
  }
}

function mergeChunks(chunks: Uint8Array[], totalLength: number): Uint8Array {
  const merged = new Uint8Array(totalLength);
  let cursor = 0;
  for (const chunk of chunks) {
    merged.set(chunk, cursor);
    cursor += chunk.length;
  }
  return merged;
}

function parseDnsResponseAll(packet: Uint8Array, allowedRcodes: number[] = []): Record<string, string[]> {
  if (packet.length < 12) {
    throw new Error("DNS response packet too short");
  }

  const flags = readUint16(packet, 2);
  const rcode = flags & 0x000f;
  const acceptedRcodes = new Set([0, 3, ...allowedRcodes]);
  if (!acceptedRcodes.has(rcode)) {
    throw new Error(`DNS response error rcode=${rcode}`);
  }

  if (rcode !== 0) {
    return {};
  }

  const questionCount = readUint16(packet, 4);
  const answerCount = readUint16(packet, 6);
  const authorityCount = readUint16(packet, 8);

  let offset = 12;
  for (let i = 0; i < questionCount; i += 1) {
    const questionName = decodeQName(packet, offset);
    offset = questionName.offset + 4;
  }

  const valuesByType: Record<string, Set<string>> = {};
  const sectionCount = answerCount + authorityCount;

  for (let i = 0; i < sectionCount; i += 1) {
    const rrName = decodeQName(packet, offset);
    offset = rrName.offset;

    const rrType = readUint16(packet, offset);
    offset += 2;

    offset += 2;
    offset += 4;

    const rdLength = readUint16(packet, offset);
    offset += 2;

    const rdataOffset = offset;
    offset += rdLength;

    const recordType = DNS_CODE_TO_TYPE[rrType] || `TYPE${rrType}`;
    const parsed = parseRdata(packet, rrType, rdataOffset, rdLength);
    const normalized = normalizeRecordValue(recordType, parsed);
    valuesByType[recordType] = valuesByType[recordType] || new Set<string>();
    valuesByType[recordType].add(normalized);
  }

  const out: Record<string, string[]> = {};
  for (const [type, values] of Object.entries(valuesByType)) {
    out[type] = Array.from(values).sort();
  }

  return out;
}

function parseDnsResponse(packet: Uint8Array, queryTypeCode: number, allowedRcodes: number[] = []): string[] {
  const allRecords = parseDnsResponseAll(packet, allowedRcodes);
  const recordType = DNS_CODE_TO_TYPE[queryTypeCode] || `TYPE${queryTypeCode}`;
  return allRecords[recordType] || [];
}

async function queryDnsOverTcp(serverIp: string, domain: string, typeCode: number): Promise<string[]> {
  const queryId = crypto.getRandomValues(new Uint16Array(1))[0];
  const dnsPayload = buildDnsQuery(domain, typeCode, queryId);
  const frame = new Uint8Array(dnsPayload.length + 2);
  frame[0] = (dnsPayload.length >> 8) & 0xff;
  frame[1] = dnsPayload.length & 0xff;
  frame.set(dnsPayload, 2);

  const socket = connect({
    hostname: serverIp,
    port: 53
  });

  try {
    const writer = socket.writable.getWriter();
    await writer.write(frame);
    writer.releaseLock();

    const response = await readDnsTcpResponse(socket);
    return parseDnsResponse(response, typeCode, [4, 5]);
  } finally {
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

function getTypeCode(type: string): number {
  const typeCode = DNS_TYPE_TO_CODE[type];
  if (!typeCode) {
    throw new Error(`Unsupported DNS type: ${type}`);
  }
  return typeCode;
}

function getAllKnownRecordTypes(): string[] {
  return Object.keys(DNS_TYPE_TO_CODE)
    .filter((type) => type !== "ANY")
    .sort();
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
  const aggregate: Record<string, Set<string>> = {};
  const successfulTypes = new Set<string>();
  const failureSamples: string[] = [];

  for (const type of targetTypes) {
    aggregate[type] = new Set<string>();
  }

  for (const nameserver of nameservers.slice(0, 3)) {
    if (successfulTypes.size === targetTypes.length) {
      break;
    }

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

    const candidateIps = ips.slice(0, 2);
    const pendingTypes = targetTypes.filter((type) => !successfulTypes.has(type));
    for (const type of pendingTypes) {
      const typeCode = getTypeCode(type);
      let result: string[] | null = null;
      let lastError: unknown = null;

      for (const ip of candidateIps) {
        try {
          result = await withTimeout(queryDnsOverTcp(ip, domain, typeCode), 5000, `Query ${domain} ${type} via ${nameserver}`);
          break;
        } catch (error) {
          lastError = error;
        }
      }

      if (result === null) {
        if (failureSamples.length < 6) {
          failureSamples.push(`Failed ${domain} ${type} on ${nameserver}: ${String(lastError)}`);
        }
        continue;
      }

      successfulTypes.add(type);
      for (const value of result) {
        aggregate[type].add(value);
      }
    }
  }

  if (successfulTypes.size === 0) {
    const sample = failureSamples[0] ? ` ${failureSamples[0]}` : "";
    throw new Error(`No successful authoritative DNS answers for ${domain}.${sample}`);
  }

  const missingTypes = targetTypes.filter((type) => !successfulTypes.has(type));
  if (missingTypes.length > 0) {
    const sample = failureSamples[0] ? ` ${failureSamples[0]}` : "";
    throw new Error(`Incomplete authoritative response for ${domain}; missing types: ${missingTypes.join(", ")}.${sample}`);
  }

  const records: Record<string, string[]> = {};
  for (const [type, values] of Object.entries(aggregate)) {
    records[type] = Array.from(values).sort();
  }

  return { records, warnings: [] };
}

async function queryRecursiveRecords(env: Env, domain: string, types: string[]): Promise<{ records: Record<string, string[]>; warnings: string[] }> {
  const targetTypes = types.includes("ANY") ? getAllKnownRecordTypes() : types.filter((type) => type !== "ANY");
  const warnings: string[] = [];
  const records: Record<string, string[]> = {};
  let successCount = 0;

  for (const type of targetTypes) {
    try {
      const answers = await withTimeout(queryDoh(env, domain, type), 5000, `Fallback recursive ${domain} ${type}`);
      const normalized = answers
        .filter((answer) => answer.type === getTypeCode(type))
        .map((answer) => normalizeRecordValue(type, answer.data));
      records[type] = Array.from(new Set(normalized)).sort();
      successCount += 1;
    } catch (error) {
      records[type] = [];
      if (warnings.length < 6) {
        warnings.push(`Fallback recursive lookup failed for ${domain} ${type}: ${String(error)}`);
      }
    }
  }

  if (successCount === 0) {
    const sample = warnings[0] ? ` ${warnings[0]}` : "";
    throw new Error(`No successful recursive DNS answers for ${domain}.${sample}`);
  }

  return { records, warnings };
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
      if (fallback.warnings.length > 0) {
        warnings.unshift(`Authoritative lookup failed for ${domain}; using recursive fallback: ${String(authoritativeError)}`);
      }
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

function arrayDiff(before: string[], after: string[]): { added: string[]; removed: string[] } {
  const beforeSet = new Set(before);
  const afterSet = new Set(after);

  const added = after.filter((item) => !beforeSet.has(item));
  const removed = before.filter((item) => !afterSet.has(item));

  return {
    added: Array.from(new Set(added)).sort(),
    removed: Array.from(new Set(removed)).sort()
  };
}

export function diffSnapshots(previous: DomainSnapshot, current: DomainSnapshot): SnapshotDiff {
  const allTypes = Array.from(new Set([...Object.keys(previous.records), ...Object.keys(current.records)])).sort();
  const added: Record<string, string[]> = {};
  const removed: Record<string, string[]> = {};
  const changedTypes: string[] = [];

  for (const type of allTypes) {
    const before = previous.records[type] || [];
    const after = current.records[type] || [];
    const delta = arrayDiff(before, after);

    if (delta.added.length > 0 || delta.removed.length > 0) {
      changedTypes.push(type);
      if (delta.added.length > 0) {
        added[type] = delta.added;
      }
      if (delta.removed.length > 0) {
        removed[type] = delta.removed;
      }
    }
  }

  const nsDelta = arrayDiff(previous.nameservers, current.nameservers);
  const nameserverChanged = nsDelta.added.length > 0 || nsDelta.removed.length > 0;

  if (nsDelta.added.length > 0) {
    added.NS = Array.from(new Set([...(added.NS || []), ...nsDelta.added])).sort();
  }
  if (nsDelta.removed.length > 0) {
    removed.NS = Array.from(new Set([...(removed.NS || []), ...nsDelta.removed])).sort();
  }
  if (nameserverChanged && !changedTypes.includes("NS")) {
    changedTypes.push("NS");
    changedTypes.sort();
  }

  return {
    nameserverChanged,
    changedTypes,
    added,
    removed
  };
}

export function hashSnapshot(snapshot: DomainSnapshot): string {
  const normalizedRecords: Record<string, string[]> = {};
  for (const type of Object.keys(snapshot.records).sort()) {
    const values = snapshot.records[type] || [];
    normalizedRecords[type] = Array.from(new Set(values)).sort();
  }

  return stableStringify({
    schemaVersion: snapshot.schemaVersion || 1,
    domain: snapshot.domain.toLowerCase(),
    nameservers: Array.from(new Set(snapshot.nameservers)).sort(),
    records: normalizedRecords
  });
}

export function summarizeDiff(diff: SnapshotDiff): string {
  if (diff.changedTypes.length === 0) {
    return "No DNS changes detected";
  }

  const typeSummary = diff.changedTypes.join(", ");
  const nsNote = diff.nameserverChanged ? " (authoritative NS changed)" : "";
  return `Changed record types: ${typeSummary}${nsNote}`;
}
