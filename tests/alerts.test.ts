import assert from "node:assert/strict";
import test from "node:test";

import { buildWebhookEnvelope } from "../src/alerts";
import type { AlertPayload } from "../src/types";

test("buildWebhookEnvelope includes explicit before/after details for dns changes", () => {
  const payload: AlertPayload = {
    kind: "dns_change",
    domain: "example.com",
    at: "2026-02-12T00:00:00.000Z",
    summary: "A record changed",
    diff: {
      nameserverChanged: true,
      changedTypes: ["A", "AAAA"],
      added: { A: ["203.0.113.11"], AAAA: ["2001:db8::10"] },
      removed: { A: ["203.0.113.10"], AAAA: [] }
    },
    previousSnapshot: {
      domain: "example.com",
      nameservers: ["ns1.old.example", "ns2.old.example"],
      records: {
        A: ["203.0.113.10"]
      },
      checkedAt: "2026-02-11T00:00:00.000Z"
    },
    currentSnapshot: {
      domain: "example.com",
      nameservers: ["ns1.new.example", "ns2.new.example"],
      records: {
        A: ["203.0.113.11"],
        AAAA: ["2001:db8::10"]
      },
      checkedAt: "2026-02-12T00:00:00.000Z"
    }
  };

  const envelope = buildWebhookEnvelope(payload);
  assert.equal(envelope.eventType, "dns_change");
  assert.equal(envelope.domain, "example.com");
  assert.ok(Array.isArray(envelope.changes));
  assert.deepEqual(envelope.changes, [
    {
      type: "A",
      before: ["203.0.113.10"],
      after: ["203.0.113.11"],
      added: ["203.0.113.11"],
      removed: ["203.0.113.10"]
    },
    {
      type: "AAAA",
      before: [],
      after: ["2001:db8::10"],
      added: ["2001:db8::10"],
      removed: []
    }
  ]);
  assert.deepEqual(envelope.nameservers, {
    changed: true,
    before: ["ns1.old.example", "ns2.old.example"],
    after: ["ns1.new.example", "ns2.new.example"],
    added: ["ns1.new.example", "ns2.new.example"],
    removed: ["ns1.old.example", "ns2.old.example"]
  });
});

test("buildWebhookEnvelope includes error details for dns errors", () => {
  const payload: AlertPayload = {
    kind: "dns_error",
    domain: "example.com",
    at: "2026-02-12T01:00:00.000Z",
    summary: "Lookup failed",
    error: "Authoritative lookup timeout"
  };

  const envelope = buildWebhookEnvelope(payload);
  assert.deepEqual(envelope, {
    version: "2026-02-12",
    source: "dnsdetector",
    eventType: "dns_error",
    domain: "example.com",
    at: "2026-02-12T01:00:00.000Z",
    summary: "Lookup failed",
    error: "Authoritative lookup timeout"
  });
});
