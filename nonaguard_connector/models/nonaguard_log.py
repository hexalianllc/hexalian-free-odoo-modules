# -*- coding: utf-8 -*-
# Part of NonaGuard. See LICENSE file for full copyright and licensing details.

"""
NonaGuard Activity Log — structured audit trail for every connector action.
"""

from odoo import fields, models


class NonaGuardLog(models.Model):
    """Persistent structured log for all NonaGuard operations."""

    _name = "nonaguard.log"
    _description = "NonaGuard Activity Log"
    _order = "create_date desc"
    _rec_name = "message"

    level = fields.Selection(
        [
            ("debug", "Debug"),
            ("info", "Info"),
            ("warning", "Warning"),
            ("error", "Error"),
        ],
        string="Level",
        required=True,
        default="info",
        readonly=True,
    )
    category = fields.Selection(
        [
            ("sync", "Sync"),
            ("heartbeat", "Heartbeat"),
            ("connection", "Connection"),
            ("webhook", "Webhook"),
            ("diagnostic", "Diagnostic"),
            ("cleanup", "Cleanup"),
            ("other", "Other"),
        ],
        string="Category",
        required=True,
        default="other",
        readonly=True,
    )
    message = fields.Text(
        string="Message",
        required=True,
        readonly=True,
    )
