# DNSDetector (Cloudflare Workers)

DNSDetector monitors authoritative DNS records and alerts on any detected changes.

## One-command setup

This project now supports a guided deploy wizard.

1. Install dependencies:

```bash
npm install
```

2. Run deploy:

```bash
npm run deploy
```

Note: Wrangler currently requires Node.js 20+.

On first run, the wizard asks for:

- Worker name
- D1 database name
- Admin password
- Optional initial domains (comma-separated)
- Optional global Slack webhook
- Optional global generic webhook

If `wrangler.toml` already has a D1 database configured, reruns default to the existing deployment values so you can press Enter through prompts.

Rerun behavior:

- defaults to reusing the existing D1 database
- does not require changing admin password unless you choose to
- does not overwrite domains/global webhooks unless you choose to
- still deploys and prints a fresh one-time login URL

Reset options:

- interactive: choose `Completely reset existing data?` in the wizard
- CLI flag: `npm run deploy -- --reset`

Then it will automatically:

- install/update local `wrangler@latest` before running deploy steps
- run `wrangler login` automatically only if a deploy step needs auth
- create D1 database
- update `wrangler.toml` with DB ID/name + worker name
- run schema migration
- seed admin password + settings/domains
- deploy the Worker
- print the Worker URL
- print a one-time direct login URL (`?login_token=...`, expires in 1 hour)

After deploy, either:

- open the one-time direct login URL printed by the wizard, or
- open the Worker URL and log in with the password you entered.

The direct login URL is single-use and expires quickly, so copy/use it right away.

## Quality checks

Run lint/static checks:

```bash
npm run lint
```

Run TypeScript build check:

```bash
npm run build
```

Run auth/session tests:

```bash
npm test
```

## What it does

- Password-protected admin UI
- Add/edit/delete monitored domains
- Scheduled checks (default every 5 minutes, round-robin one enabled domain per tick to stay within Worker limits)
- Authoritative DNS querying:
  - discovers current NS records
  - resolves NS hostnames to IPs
- checks a broad record type set by default (A, AAAA, NS, CNAME, MX, TXT, SRV, CAA, DS, DNSSEC-related, and more; SOA and HTTPS are off by default because they can churn frequently)
- attempts direct TCP/53 queries to an authoritative NS first
- falls back to recursive DoH when authoritative lookups fail or are incomplete
- Detects changes and stores full before/after snapshots
- Sends alerts for:
  - DNS changes
  - DNS check errors/warnings
- Dashboard with:
  - current domain status
  - recent changes with diff details
  - simple change-activity graph

## Custom domain routing (for paths like /qr/*)

If your domain is in Cloudflare, route paths directly to this Worker.

1. Open **Cloudflare Dashboard**.
2. Go to **Workers & Pages -> your worker -> Settings -> Triggers -> Add Route**.
3. Select your zone (for example `mydomain.co`).
4. Add one of these route patterns:
   - `mydomain.co/qr/*` (only `/qr/...` paths)
   - `mydomain.co/*` (all paths)
5. Save.

Then requests like `https://mydomain.co/qr/12334235344` will hit this Worker.

## Important scope note

Without zone transfer (AXFR), there is no universal way to discover every record across every hostname in a zone. DNSDetector monitors configured domains/FQDNs and checks a broad set of record types at those names.

## Runtime variables

Configured in `wrangler.toml` `[vars]` section or Cloudflare dashboard:

- `AUTH_COOKIE_NAME` (default: `dnsdetector_session`)
- `SESSION_TTL_HOURS` (default: `168`)
- `RECURSIVE_DOH_URL` (default: `https://cloudflare-dns.com/dns-query`)
- `CHECK_RECORD_TYPES` (CSV list, or `ANY`/`ALL` for all-type mode)
- `GLOBAL_SLACK_WEBHOOK` (optional fallback)
- `GLOBAL_WEBHOOK_URL` (optional fallback)

Per-domain webhooks can be set in the dashboard and override/augment global settings.

## Checked record types

Default:

- Broad known record-type list, with `SOA` and `HTTPS` excluded by default to reduce noisy churn alerts.
- `ANY`/`ALL` mode still expands to the same default list above and stores empty arrays for missing types, instead of failing.

Override with `CHECK_RECORD_TYPES`.

## Security notes

- Password is PBKDF2-hashed with per-user salt.
- Session tokens are random and stored hashed.
- Cookies are `HttpOnly`, `Secure`, and `SameSite=Strict`.

## Troubleshooting

- If login was configured with an older build and now always says invalid password, rerun `npm run deploy` to reset the admin password with the current hashing settings.
