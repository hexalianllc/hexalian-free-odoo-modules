# Sales Margin Analyzer

Real-time profit margin tracking on sales orders with visual health indicators and cost protection.

**License:** LGPL-3 · **Odoo:** 17.0 Community & Enterprise · **Author:** Hexalian LLC

## Features

- **Real-Time Margin Calculation** — see profit margins instantly while building quotes
- **Visual Health Indicators** — color-coded badges (green/yellow/red) for instant margin assessment
- **Per-Line Visibility** — track margin on every order line
- **Cost Protection** — optional cost visibility with security groups (manager-only access)
- **Loss Prevention** — bright red alerts when selling below cost
- **Configurable Thresholds** — set healthy/warning/danger margin levels
- **Order Summary** — total margin amount and percentage at a glance
- **Role-Based Access** — control who sees costs vs margins

## Install

1. Clone this repo into your Odoo addons path:
   ```
   git clone https://github.com/hexalian/hexalian-free-odoo-modules
   ```
2. Update Odoo apps list (`Apps → Update Apps List`)
3. Install **Sales Margin Analyzer**

## Configuration

1. Go to **Sales → Configuration → Settings**
2. Enable margin display and set your threshold percentages
3. Assign security groups for cost visibility (optional)
4. Ensure product cost prices are populated

## Usage

When creating a quotation, each order line shows a margin badge (green/yellow/red). The order summary displays total margin amount and percentage. If a line is below cost, a red alert appears.

## Models

| Model | Description |
|-------|-------------|
| `sale.order` | Extended with `total_margin_amount`, `total_margin_percent`, `margin_health_status` |
| `sale.order.line` | Extended with `line_cost`, `margin_amount`, `margin_percent`, `margin_status` |
| `res.config.settings` | Threshold and visibility configuration |

## Changelog

See [CHANGELOG.md](./CHANGELOG.md)

---

*Part of the Hexalian Free Odoo Modules collection. [Premium modules](https://hexalian.com/store) also available.*
