# Smart Notes & Templates

Dynamic PDF notes with reusable templates and Jinja2 variables for sales orders, purchases, and invoices.

**License:** LGPL-3 · **Odoo:** 17.0, 18.0, 19.0 Community & Enterprise · **Author:** Hexalian LLC

## Features

- **Dynamic Note Templates** — create a library of reusable notes (delivery terms, payment instructions, etc.)
- **Smart Variables** — use placeholders like `{{ object.partner_id.name }}` or `{{ object.amount_total }}` to auto-fill real data
- **Auto-Copy Intelligence** — configure templates to automatically propagate from sales orders to invoices/bills
- **Dual-Mode Visibility** — toggle "Print Note" to switch between public messages (PDF reports) and private internal notes (backend only)
- **Multi-Module Support** — works with Sales, Purchase, and Invoicing

## Install

1. Clone this repo into your Odoo addons path:
   ```
   git clone https://github.com/hexalian/hexalian-free-odoo-modules
   ```
2. Update Odoo apps list (`Apps → Update Apps List`)
3. Install **Smart Notes & Templates**

## Configuration

1. Go to **Notes → Templates** and create reusable templates
2. Use `{{ object.field_name }}` syntax for dynamic variables
3. Assign templates to document types (SO, PO, Invoice)
4. Toggle "Print Note" to control public vs internal visibility

## Usage

After configuration, notes appear automatically on PDF reports. Use the template library to insert standardized text with dynamic data placeholders.

## Models

| Model | Description |
|-------|-------------|
| `hex.note.template` | Reusable note template with Jinja2 rendering |
| `sale.order` | Note integration for sales orders |
| `account.move` | Note integration for invoices |
| `purchase.order` | Note integration for purchase orders |

## Changelog

See [CHANGELOG.md](./CHANGELOG.md)

---

*Part of the Hexalian Free Odoo Modules collection. [Premium modules](https://hexalian.com/store) also available.*
