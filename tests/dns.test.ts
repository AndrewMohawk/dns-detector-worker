import assert from "node:assert/strict";
import test from "node:test";

import { buildDnsQuery, parseDnsResponse } from "../src/dns-protocol";
import { DnsTcpFramedReader, frameDnsTcpPayload } from "../src/dns-tcp";
import { diffSnapshots, hashSnapshot } from "../src/dns-snapshot";
import type { DomainSnapshot } from "../src/types";

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function streamFromChunks(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
      controller.close();
    }
  });
}

function makeDnsHeader(opts: { id?: number; flags?: number; qdcount?: number; ancount?: number; nscount?: number; arcount?: number }): Uint8Array {
  const out = new Uint8Array(12);
  const view = new DataView(out.buffer);
  view.setUint16(0, opts.id ?? 0x1234);
  view.setUint16(2, opts.flags ?? 0x8000);
  view.setUint16(4, opts.qdcount ?? 0);
  view.setUint16(6, opts.ancount ?? 0);
  view.setUint16(8, opts.nscount ?? 0);
  view.setUint16(10, opts.arcount ?? 0);
  return out;
}

test("buildDnsQuery sets RD=0 by default", () => {
  const packet = buildDnsQuery("example.com", 1, 0x1234);
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const flags = view.getUint16(2);
  assert.equal(flags & 0x0100, 0);
});

test("buildDnsQuery sets RD=1 when recursionDesired=true", () => {
  const packet = buildDnsQuery("example.com", 1, 0x1234, { recursionDesired: true });
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const flags = view.getUint16(2);
  assert.equal(flags & 0x0100, 0x0100);
});

test("parseDnsResponse allows NOTIMP/REFUSED rcodes when configured", () => {
  const notImpPacket = makeDnsHeader({ flags: 0x8004 });
  const refusedPacket = makeDnsHeader({ flags: 0x8005 });

  assert.deepEqual(parseDnsResponse(notImpPacket, 1, [4, 5]), []);
  assert.deepEqual(parseDnsResponse(refusedPacket, 1, [4, 5]), []);
});

test("parseDnsResponse throws for NOTIMP when not explicitly allowed", () => {
  const notImpPacket = makeDnsHeader({ flags: 0x8004 });
  assert.throws(() => parseDnsResponse(notImpPacket, 1), /rcode=4/);
});

test("DnsTcpFramedReader reads two frames from a single chunk", async () => {
  const payload1 = new Uint8Array([1, 2, 3]);
  const payload2 = new Uint8Array([9, 8]);
  const combined = concatBytes(frameDnsTcpPayload(payload1), frameDnsTcpPayload(payload2));

  const reader = new DnsTcpFramedReader(streamFromChunks([combined]));
  try {
    const got1 = await reader.readFrame();
    const got2 = await reader.readFrame();
    assert.deepEqual(Array.from(got1), Array.from(payload1));
    assert.deepEqual(Array.from(got2), Array.from(payload2));
  } finally {
    reader.release();
  }
});

test("DnsTcpFramedReader reads frames split across chunks", async () => {
  const payload1 = new Uint8Array([1, 2, 3, 4, 5]);
  const payload2 = new Uint8Array([9, 8, 7]);
  const combined = concatBytes(frameDnsTcpPayload(payload1), frameDnsTcpPayload(payload2));

  const chunks = [combined.slice(0, 1), combined.slice(1, 6), combined.slice(6)];
  const reader = new DnsTcpFramedReader(streamFromChunks(chunks));
  try {
    const got1 = await reader.readFrame();
    const got2 = await reader.readFrame();
    assert.deepEqual(Array.from(got1), Array.from(payload1));
    assert.deepEqual(Array.from(got2), Array.from(payload2));
  } finally {
    reader.release();
  }
});

test("diffSnapshots reports NS changes as type NS", () => {
  const previous: DomainSnapshot = {
    domain: "example.com",
    nameservers: ["ns1.example.net"],
    records: { A: ["1.1.1.1"] },
    checkedAt: "2026-01-01T00:00:00.000Z",
    schemaVersion: 3
  };

  const current: DomainSnapshot = {
    domain: "example.com",
    nameservers: ["ns2.example.net"],
    records: { A: ["1.1.1.1"] },
    checkedAt: "2026-01-02T00:00:00.000Z",
    schemaVersion: 3
  };

  const diff = diffSnapshots(previous, current);
  assert.equal(diff.nameserverChanged, true);
  assert.ok(diff.changedTypes.includes("NS"));
  assert.deepEqual(diff.added.NS, ["ns2.example.net"]);
  assert.deepEqual(diff.removed.NS, ["ns1.example.net"]);
});

test("hashSnapshot is stable across record ordering and duplicates", () => {
  const snapshotA: DomainSnapshot = {
    domain: "Example.COM",
    nameservers: ["ns2.example.net", "ns1.example.net", "ns1.example.net"],
    records: { A: ["2.2.2.2", "1.1.1.1", "1.1.1.1"] },
    checkedAt: "2026-01-01T00:00:00.000Z",
    schemaVersion: 3
  };

  const snapshotB: DomainSnapshot = {
    domain: "example.com",
    nameservers: ["ns1.example.net", "ns2.example.net"],
    records: { A: ["1.1.1.1", "2.2.2.2"] },
    checkedAt: "2026-01-01T00:00:00.000Z",
    schemaVersion: 3
  };

  assert.equal(hashSnapshot(snapshotA), hashSnapshot(snapshotB));
});
