# Hexalian Free Odoo Modules

[![License: LGPL-3](https://img.shields.io/badge/License-LGPL--3-blue.svg)](https://www.gnu.org/licenses/lgpl-3.0)
[![Odoo](https://img.shields.io/badge/Odoo-17.0-a8492b.svg)](https://www.odoo.com)
[![GitHub repo](https://img.shields.io/badge/GitHub-hexalian--free--odoo--modules-181717?logo=github)](https://github.com/hexalian/hexalian-free-odoo-modules)

Production-grade Odoo modules by [Hexalian LLC](https://hexalian.com) — free, open-source, and LGPL-3 licensed.

## Modules

| Module | Version | Description |
|--------|---------|-------------|
| [Sales Margin Analyzer](hex_sale_margin_analyzer/) | 1.0.1 | Real-time profit margin tracking on sales orders with visual health indicators and loss prevention |
| [Smart Notes & Templates](hex_sale_quick_notes/) | 1.2.1 | Dynamic PDF notes with reusable templates and Jinja2 variables for SO, PO, and invoices |
| [NonaGuard Connector](nonaguard_connector/) | 17.0.5.0.0 | Connect Odoo to NonaGuard for AI-powered security audits, health monitoring, and upgrade readiness |

## Quick Start

```bash
git clone https://github.com/hexalian/hexalian-free-odoo-modules
```

Add the cloned directory to your Odoo `addons_path`, update the apps list, and install any module via **Apps** menu.

### Prerequisites

- Odoo 17.0 Community or Enterprise
- Python 3.8+
- `nonaguard_connector` requires: `pip install cryptography`

## Documentation

Each module has its own README:

- [hex_sale_margin_analyzer/README.md](hex_sale_margin_analyzer/README.md)
- [hex_sale_quick_notes/README.md](hex_sale_quick_notes/README.md)
- [nonaguard_connector/README.md](nonaguard_connector/README.md)

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

These modules are licensed under the **GNU Lesser General Public License v3.0** (LGPL-3). See individual `LICENSE` files in each module directory.

## Ecosystem

- **Store:** [hexalian.com/store](https://hexalian.com/store) — premium Odoo modules
- **NonaGuard:** [nonaguard.com](https://nonaguard.com) — Odoo security & health platform
- **Books:** [hexalian.com/books](https://hexalian.com/books) — Odoo guides and technical books
