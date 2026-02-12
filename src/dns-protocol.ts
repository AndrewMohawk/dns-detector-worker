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

export function normalizeRecordValue(type: string, value: string): string {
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

export function buildDnsQuery(domain: string, typeCode: number, id: number, opts?: { recursionDesired?: boolean }): Uint8Array {
  const qName = encodeQName(domain);
  const packet = new Uint8Array(12 + qName.length + 4);
  const view = new DataView(packet.buffer);

  view.setUint16(0, id);

  // Flags: only set RD when explicitly requested.
  const recursionDesired = Boolean(opts?.recursionDesired);
  view.setUint16(2, recursionDesired ? 0x0100 : 0x0000);

  view.setUint16(4, 1);
  view.setUint16(6, 0);
  view.setUint16(8, 0);
  view.setUint16(10, 0);

  packet.set(qName, 12);
  view.setUint16(12 + qName.length, typeCode);
  view.setUint16(12 + qName.length + 2, 1);

  return packet;
}

export function parseDnsResponseAll(packet: Uint8Array, allowedRcodes: number[] = []): Record<string, string[]> {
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

export function parseDnsResponse(packet: Uint8Array, queryTypeCode: number, allowedRcodes: number[] = []): string[] {
  const allRecords = parseDnsResponseAll(packet, allowedRcodes);
  const recordType = DNS_CODE_TO_TYPE[queryTypeCode] || `TYPE${queryTypeCode}`;
  return allRecords[recordType] || [];
}

export function getTypeCode(type: string): number {
  const typeCode = DNS_TYPE_TO_CODE[type];
  if (!typeCode) {
    throw new Error(`Unsupported DNS type: ${type}`);
  }
  return typeCode;
}

export function getAllKnownRecordTypes(): string[] {
  return Object.keys(DNS_TYPE_TO_CODE)
    .filter((type) => type !== "ANY")
    .sort();
}

export { DNS_CODE_TO_TYPE, DNS_TYPE_TO_CODE };

