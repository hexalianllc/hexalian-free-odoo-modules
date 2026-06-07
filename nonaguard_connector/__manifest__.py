# -*- coding: utf-8 -*-
# Part of NonaGuard. See LICENSE file for full copyright and licensing details.

{
    "name": "NonaGuard — Odoo Security Audit & Health Monitor",
    "version": "17.0.5.0.0",
    "category": "Technical",
    "summary": "AI-powered Odoo security audit, health monitoring & risk scoring. "
               "250+ automated checks, business health monitoring, upgrade readiness.",
    "description": """
        NonaGuard Connector — Odoo Security Audit & Health Monitor

        Install this lightweight connector and get instant visibility into security
        risks, compliance gaps, upgrade readiness, and financial data quality.

        Features:
        - AI-assisted risk scoring with grade A-F (same engine as SaaS scans)
        - 10-point configuration compliance checklist
        - AI-assisted upgrade readiness assessment with target version scoring
        - Module inventory sync with custom/OCA/SA classification
        - Permission audit and AI-prioritized security risk analysis
        - Business health monitoring (invoices, bank reconciliation, cash flow)
        - Accounting & financial health (fiscal lock dates, SOD violations)
        - Email health, backup status, and storage metrics
        - Cron health monitoring with stuck job detection
        - User security audit (2FA, inactive admins)
        - Performance metrics, anomaly detection, and deprecation warnings
        - Circuit breaker with automatic failure throttling
        - Comprehensive activity logging and diagnostics
        - Hourly heartbeat with automatic retry
        - Remote commands via HMAC-verified webhooks
        - Automatic cleanup of historical data
    """,
    "author": "Hexalian LLC",
    "website": "https://nonaguard.com",
    "license": "LGPL-3",
    "depends": ["base", "base_setup"],
    "external_dependencies": {
        "python": ["cryptography"],
    },
    "data": [
        "security/nonaguard_security.xml",
        "security/ir.model.access.csv",
        "data/ir_config_parameter.xml",
        "data/ir_cron.xml",
        "wizards/nonaguard_setup_wizard_views.xml",
        "views/res_config_settings_views.xml",
        "views/nonaguard_scan_views.xml",
    ],
    "images": ["static/description/icon.png"],
    "installable": True,
    "application": True,
    "auto_install": False,
    "post_init_hook": "_post_init_hook",
    "uninstall_hook": "_uninstall_hook",

    # Odoo App Store metadata
    "support": "support@hexalian.com",
    "price": 0,
    "currency": "USD",
}
