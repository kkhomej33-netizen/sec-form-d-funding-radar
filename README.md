# SEC Form D Funding Radar — Zero-Dependency CLI & GitHub Action

[![Apify Cloud Engine](https://img.shields.io/badge/Apify%20Enrichment-sec--edgar--funding--leads-00b894)](https://apify.com/kkhome/sec-edgar-funding-leads)
[![Official MCP Registry (10)](https://img.shields.io/badge/Official%20MCP%20Registry-10%20Remote%20Servers-1f6feb)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.kkhomej33-netizen)
[![noctua-b2b-mcp](https://img.shields.io/badge/MCP%20Server-noctua--b2b--mcp-7c3aed)](https://github.com/kkhomej33-netizen/noctua-b2b-mcp)
[![Python 3.11+ Stdlib Only](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-2ea44f)](scripts/run_sec_radar.py)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Catch **newly funded US operating startups** minutes after their **SEC Form D** private-placement filings hit EDGAR — before press releases, TechCrunch, or Crunchbase updates — with **zero third-party Python dependencies**, **zero servers**, and **zero API keys required** in Standalone Free Mode.

Built for **VC sourcing teams, B2B sales & RevOps pipelines, GTM engineers, and executive recruiters**:
- **Standalone Free Mode ($0, No API Key)**: Connects directly to official **SEC EDGAR Atom + `primary_doc.xml`** with compliant custom `User-Agent`, smooth rate limiting, automatic `index.json` fallback, operating-startup filtering (strips out hedge funds, VC funds, SPVs, and Section 3(c) pooled vehicles), and minimum round-size filtering (e.g., `>= $1,000,000`).
- **Apify Pro Enrichment Mode (Add `APIFY_TOKEN`)**: Automatically upgrades to **[`kkhome/sec-edgar-funding-leads`](https://apify.com/kkhome/sec-edgar-funding-leads)** (`256 MB` pure-HTTP Standby engine, `$1.50 / 1,000 filings`) to attach **corporate websites, public business emails, B2B tech stack signals, social links, full-text EFTS search, and Named KVS cross-run deduplication**.
- **5 Native Alert Channels + Strict SSRF Guardrails**: Delivers rich digests to **Slack, Discord, Feishu (Lark), DingTalk (`msgtype`), Microsoft Teams (Adaptive Cards), or generic JSON** webhooks — with HTTPS-only enforcement, DNS rebinding IP checks, and redirect blocking.

---

## Standalone Free Mode vs. Apify Pro Enrichment Mode

| Capability | Standalone Free Mode (Default, `$0`) | Apify Pro Mode (`APIFY_TOKEN` -> [`kkhome/sec-edgar-funding-leads`](https://apify.com/kkhome/sec-edgar-funding-leads)) |
| :--- | :--- | :--- |
| **API Key Required** | **None** (direct official SEC EDGAR Atom + XML) | Free Apify account (`$5/mo` free credit included) |
| **Form D XML Extraction** | Company, CIK, `totalOfferingAmount`, `totalAmountSold`, Rule `506(b)`/`506(c)`, industry, location, executives | Same full XML schema + multi-day **EFTS full-text & date-range search** (`daysBack` up to 365) |
| **Operating-Startup Filter** | Built-in `exclude_pooled_funds` (drops Section 3(c), LP funds & SPVs) | Built-in `excludePooledFunds` + fast EFTS pre-pruning |
| **Website, Public Emails & Tech Stack** | Form D official fields only | **Automated polite HTTP enrichment** (`companyWebsite`, `contactEmails`, `techSignals`, `socialLinks`) |
| **Cross-Run Deduplication** | Optional local JSON `--state-file` | **Managed Apify Named Key-Value Store** (`skipPreviousFilings: true`) |
| **Public 10-K / 10-Q / 8-K + XBRL & MCP** | Form D only | Dual-mode **Form D + Public Filings/XBRL** + native Standby `/mcp` |

> **Golden GTM Pairing:** Combine newly funded SEC Form D startups from **[`kkhome/sec-edgar-funding-leads`](https://apify.com/kkhome/sec-edgar-funding-leads)** with 6,400+ daily-synced Y Combinator startups actively hiring from **[`kkhome/yc-startup-founder-leads`](https://apify.com/kkhome/yc-startup-founder-leads)** (`$2.00 / 1,000 companies` with verified public emails, ATS hiring boards, and tech signals).

---

## 30-Second Quickstart (Local CLI — Zero `pip install`)

Requires only **Python 3.11+**. Always supply a compliant SEC Fair Access `User-Agent` with your app name and contact email:

```bash
git clone https://github.com/kkhomej33-netizen/sec-form-d-funding-radar.git
cd sec-form-d-funding-radar

# 1. Free dry-run directly against official SEC EDGAR (operating startups only)
python3 scripts/run_sec_radar.py \
  --user-agent "AcmeFundingRadar/1.0 (ops@acme.com)" \
  --min-amount 1000000 \
  --exclude-pooled-funds \
  --limit 5 \
  --dry-run

# 2. Export structured JSON for Clay / HubSpot / internal scripts
python3 scripts/run_sec_radar.py \
  --user-agent "AcmeFundingRadar/1.0 (ops@acme.com)" \
  --min-amount 1000000 \
  --states CA,NY,TX,MA \
  --output-format json \
  --output-file out/form_d_leads.json \
  --dry-run

# 3. Activate Apify Pro Enrichment (corporate website + public business emails + tech stack + KVS dedup)
APIFY_TOKEN="apify_api_YOUR_TOKEN" \
python3 scripts/run_sec_radar.py \
  --min-amount 1000000 \
  --max-amount 50000000 \
  --industries Technology,Biotechnology \
  --limit 15 \
  --dry-run
```

---

## Use as a Composite GitHub Action (2-Minute Daily Automation)

Drop this workflow into `.github/workflows/sec-funding-radar.yml` in any repository:

```yaml
name: Daily SEC Form D Funding Radar

on:
  schedule:
    - cron: "30 13 * * 1-5" # Weekdays at 13:30 UTC
  workflow_dispatch:

permissions:
  contents: read

jobs:
  funding-radar:
    runs-on: ubuntu-latest
    steps:
      - name: Scan Newly Funded US Startups (SEC Form D)
        uses: kkhomej33-netizen/sec-form-d-funding-radar@v1
        with:
          # Replace with your own app name & contact email per SEC Fair Access rules
          sec_user_agent: "AcmeFundingRadar/1.0 (ops@acme.com)"
          # Optional: omit APIFY_TOKEN for 100% free direct SEC EDGAR mode,
          # or add secrets.APIFY_TOKEN to unlock website/email/tech enrichment
          apify_token: ${{ secrets.APIFY_TOKEN }}
          min_offering_amount: "1000000"
          max_offering_amount: "50000000"
          exclude_pooled_funds: "true"
          exemptions: "506(b),506(c)"
          limit: "15"
          webhook_url: ${{ secrets.WEBHOOK_URL }}
          webhook_platform: "auto"
```

### Or Fork This Repo Directly
1. Click **Fork**.
2. Go to **Settings -> Secrets and variables -> Actions**:
   - **Variables**: Set `SEC_USER_AGENT` (e.g., `AcmeFundingRadar/1.0 (ops@acme.com)`) — the bundled [`.github/workflows/daily-sec-funding-radar.yml`](.github/workflows/daily-sec-funding-radar.yml) includes a guard (`if:`) so scheduled runs gracefully skip until you configure `SEC_USER_AGENT` or `SEC_RADAR_ENABLED=true` (zero red CI emails on fresh forks!).
   - **Secrets** *(optional)*: Add `WEBHOOK_URL` for chat alerts and/or `APIFY_TOKEN` ([get a free Apify token with $5/mo credit](https://console.apify.com/settings/integrations)) to unlock full website/email/tech enrichment.
3. Open **Actions -> Daily SEC Form D Funding Radar -> Run workflow** to preview immediately in the GitHub Job Summary.

---

## Supported Webhook Channels & Built-In Security

`scripts/run_sec_radar.py` auto-detects the platform from `WEBHOOK_URL` (or honors `WEBHOOK_PLATFORM`):

1. **Slack** (`hooks.slack.com`) — Block Kit executive digest with disclosed totals, industries, states, and Form D links.
2. **Discord** (`discord.com/api/webhooks/...`) — Color-coded Rich Embeds.
3. **Feishu / Lark (飞书)** (`open.feishu.cn` / `open.larksuite.com`) — Native `interactive` card layout.
4. **DingTalk (钉钉)** (`oapi.dingtalk.com/robot/send`) — Compliant Markdown payload (`msgtype: "markdown"`).
5. **Microsoft Teams** (`*.webhook.office.com`, `logic.azure.com`, `powerplatform.com`) — Standard Adaptive Card v1.4 attachment.
6. **Generic JSON** — Clean structured payload for **n8n, Make, Clay, Zapier**, or internal webhooks.

### Security & Anti-Injection Hardening
- **Strict SSRF Guardrails**: Enforces `https://` only, rejects embedded credentials (`user:pass@`), blocks `localhost`, `*.local`, `*.internal`, cloud metadata hosts (`169.254.169.254`, `metadata.google.internal`), RFC-1918 private networks, CGNAT (`100.64.0.0/10`), loopback/link-local IPv4 & IPv6 (including `::ffff:127.0.0.1`), performs **DNS resolution IP validation** against DNS rebinding, and **disables HTTP redirects** on webhook POST requests.
- **Zero Command Injection**: Every `action.yml` and workflow input is passed strictly through `env:` variables — never interpolated directly into shell command strings.
- **Zero Supply-Chain Bloat**: 100% Python 3.11+ standard library with least-privilege workflow permissions (`contents: read`).

---

## Connect to Claude, Cursor, Antigravity & AI Agents via MCP

Want your AI agent to query SEC Form D funding leads and Y Combinator startups live? Connect over Streamable HTTP via the **[Official MCP Registry (10 Remote Servers)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.kkhomej33-netizen)** or run the unified zero-dependency **[`noctua-b2b-mcp`](https://github.com/kkhomej33-netizen/noctua-b2b-mcp)** server:

```json
{
  "mcpServers": {
    "sec-edgar-funding-leads": {
      "url": "https://kkhome--sec-edgar-funding-leads.apify.actor/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_TOKEN"
      }
    },
    "yc-startup-founder-leads": {
      "url": "https://kkhome--yc-startup-founder-leads.apify.actor/mcp",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_TOKEN"
      }
    }
  }
}
```

### One-Click Cloud Demos (Pre-Configured Apify Public Tasks)
- [Newly Funded US Startups ($1M–$50M SEC Form D + Emails)](https://apify.com/kkhome/sec-edgar-funding-leads/examples/newly-funded-us-startups-form-d-1m-50m)
- [NVIDIA, Apple & Microsoft 10-K/10-Q Filings & XBRL Metrics](https://apify.com/kkhome/sec-edgar-funding-leads/examples/sp500-sec-10k-10q-xbrl-financials)
- [Latest YC Batch Startups Actively Hiring (Emails & ATS)](https://apify.com/kkhome/yc-startup-founder-leads/examples/yc-latest-batches-hiring-startups-emails)
- [US Y Combinator AI Startups With Verified Emails & Tech](https://apify.com/kkhome/yc-startup-founder-leads/examples/us-yc-ai-startups-verified-emails-tech)

---

## Local Verification & Unit Tests

```bash
# Run full zero-dependency unit test suite (offline, mocked SEC + Apify + webhooks)
python3 -m unittest discover -s tests -p "test_*.py" -v

# Validate action.yml and workflow YAML files
ruby -ryaml -e '(["action.yml"] + Dir.glob(".github/workflows/*.yml")).each { |f| YAML.safe_load_file(f, aliases: true); puts "OK: #{f}" }'
```

---

## SEC EDGAR Fair Access, Disclosure & License

- **SEC Fair Access Compliance**: This tool accesses only public SEC EDGAR Atom feeds and Form D XML filings with a built-in rate limiter (default `4 req/s`, hard-capped at `8 req/s`, strictly below SEC's `10 req/s` guideline). You **must** configure `SEC_USER_AGENT` / `--user-agent` with your own application name and valid contact email when running in production.
- **Informational Use Only**: Data is sourced from public U.S. SEC EDGAR Form D filings (public domain). Provided for informational and workflow monitoring purposes only — not investment, legal, or securities advice.
- **Transparency**: Built and maintained independently by **Noctua Data** (`kkhome`) with AI-assisted engineering. Not affiliated with or endorsed by the U.S. Securities and Exchange Commission (SEC).
- **License**: Released under the [MIT License](LICENSE).
