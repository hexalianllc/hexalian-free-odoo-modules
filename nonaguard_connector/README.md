# NonaGuard Connector

Connect your Odoo instance to [NonaGuard](https://nonaguard.com) for AI-powered security audits, health monitoring, and upgrade readiness assessments.

**License:** LGPL-3 · **Odoo:** 17.0 Community & Enterprise · **Author:** Hexalian LLC

## Features

- **AI-Assisted Risk Scoring** — grade A-F using the same engine as NonaGuard SaaS scans
- **250+ Automated Checks** — comprehensive security and compliance scanning
- **Upgrade Readiness Assessment** — target version scoring with module compatibility analysis
- **Module Inventory Sync** — automatic classification (custom/OCA/SA)
- **Permission Audit** — AI-prioritized security risk analysis
- **Business Health Monitoring** — invoices, bank reconciliation, cash flow
- **Accounting & Financial Health** — fiscal lock dates, SOD violations
- **Email Health** — SMTP configuration validation
- **Cron Health Monitoring** — stuck job detection
- **User Security Audit** — 2FA compliance, inactive admin detection
- **Performance Metrics** — anomaly detection and deprecation warnings
- **Circuit Breaker** — automatic failure throttling
- **Remote Commands** — HMAC-verified webhooks
- **Encrypted Communication** — Fernet AES-128-CBC + HMAC-SHA256

## Install

1. Clone this repo into your Odoo addons path:
   ```
   git clone https://github.com/hexalian/hexalian-free-odoo-modules
   ```
2. Install system dependency: `pip install cryptography`
3. Update Odoo apps list (`Apps → Update Apps List`)
4. Install **NonaGuard Connector**

## Configuration

1. Create a free account at [nonaguard.com](https://nonaguard.com)
2. Copy your API key
3. In Odoo, go to **Settings → NonaGuard** and paste the API key
4. Run the first scan and review findings in the NonaGuard dashboard

## Models

| Model | Description |
|-------|-------------|
| `nonaguard.collector` | Central data collector with 50+ collector methods |
| `nonaguard.scan` | Historical record of each sync |
| `nonaguard.log` | Activity logging and diagnostics |

## Tests

```
odoo -d <db> --test-tags nonaguard_connector
```

## Changelog

See [CHANGELOG.md](./CHANGELOG.md)

---

*Part of the Hexalian Free Odoo Modules collection. [NonaGuard SaaS](https://nonaguard.com) provides the cloud dashboard for scan results.*
