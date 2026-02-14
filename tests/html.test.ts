import assert from "node:assert/strict";
import test from "node:test";

import { renderDashboard, renderLoginPage, renderSetupPage } from "../src/html";
import type { ChangeEvent, DomainConfig } from "../src/types";

function sampleDomain(overrides?: Partial<DomainConfig>): DomainConfig {
  return {
    id: 1,
    domain: "example.com",
    enabled: 1,
    slack_webhook_url: null,
    webhook_url: null,
    last_snapshot_json: null,
    last_snapshot_hash: null,
    last_checked_at: "2026-02-11T12:00:00.000Z",
    last_change_at: "2026-02-10T18:30:00.000Z",
    last_error: null,
    last_ns_json: JSON.stringify(["a.iana-servers.net", "b.iana-servers.net"]),
    created_at: "2026-02-01T00:00:00.000Z",
    updated_at: "2026-02-11T12:00:00.000Z",
    ...overrides
  };
}

function sampleChange(overrides?: Partial<ChangeEvent>): ChangeEvent {
  return {
    id: 9,
    domain_id: 1,
    changed_at: "2026-02-11T11:00:00.000Z",
    summary: "A record changed",
    diff_json: JSON.stringify({ added: { A: ["1.2.3.4"] }, removed: {} }),
    previous_snapshot_json: JSON.stringify({ records: { A: ["1.2.3.3"] } }),
    current_snapshot_json: JSON.stringify({ records: { A: ["1.2.3.4"] } }),
    domain: "example.com",
    ...overrides
  };
}

test("setup and login pages render password inputs", () => {
  const setup = renderSetupPage();
  const login = renderLoginPage();

  assert.match(setup, /type="password"/);
  assert.match(login, /type="password"/);
  assert.match(setup, /Initial domains \(comma-separated\)/);
});

test("dashboard renders chart.js and key domain actions", () => {
  const html = renderDashboard({
    domains: [sampleDomain()],
    changes: [sampleChange()],
    chartLabels: ["2026-02-10", "2026-02-11"],
    chartValues: [0, 2],
    globalSlackWebhook: "",
    globalWebhookUrl: "",
    recordTypeOptions: ["A", "AAAA", "NS", "HTTPS"],
    selectedRecordTypes: ["A", "NS"]
  });

  assert.match(html, /cdn\.jsdelivr\.net\/npm\/chart\.js/);
  assert.match(html, /<canvas id="changes-chart">/);
  assert.match(html, /\/domains\/1\/update/);
  assert.match(html, /\/domains\/1\/check/);
  assert.match(html, /\/domains\/1\/delete/);
  assert.match(html, /Webhook JSON example/);
  assert.match(html, /&quot;eventType&quot;: &quot;dns_change&quot;/);
  assert.match(html, /HTTPS and SOA are off by default because they change frequently\./);
});

test("dashboard escapes user-controlled values", () => {
  const html = renderDashboard({
    domains: [
      sampleDomain({
        domain: 'example.com"><script>alert("xss")</script>',
        last_error: '<img src=x onerror=alert("xss")>'
      })
    ],
    changes: [sampleChange({ summary: '<script>alert("xss")</script>' })],
    chartLabels: ["2026-02-11"],
    chartValues: [1],
    globalSlackWebhook: "",
    globalWebhookUrl: "",
    recordTypeOptions: ["A", "AAAA", "NS", "HTTPS"],
    selectedRecordTypes: ["A", "NS"],
    message: '<script>alert("message")</script>'
  });

  assert.doesNotMatch(html, /<script>alert\("xss"\)<\/script>/);
  assert.doesNotMatch(html, /<img src=x onerror=alert\("xss"\)>/);
  assert.match(html, /&lt;script&gt;alert\(&quot;xss&quot;\)&lt;\/script&gt;/);
  assert.match(html, /&lt;img src=x onerror=alert\(&quot;xss&quot;\)&gt;/);
});
