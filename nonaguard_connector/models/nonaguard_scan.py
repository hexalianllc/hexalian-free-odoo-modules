# -*- coding: utf-8 -*-
# Part of NonaGuard. See LICENSE file for full copyright and licensing details.

"""
NonaGuard Scan History — stores results of every data sync to the SaaS.
"""

from odoo import fields, models


class NonaGuardScan(models.Model):
    """Historical record of each NonaGuard data synchronisation."""

    _name = "nonaguard.scan"
    _description = "NonaGuard Scan History"
    _order = "scan_date desc"
    _rec_name = "name"

    name = fields.Char(
        string="Scan Reference",
        required=True,
        readonly=True,
    )
    scan_date = fields.Datetime(
        string="Scan Date",
        required=True,
        readonly=True,
        default=fields.Datetime.now,
    )
    status = fields.Selection(
        [
            ("success", "Success"),
            ("error", "Error"),
            ("pending", "Pending"),
        ],
        string="Status",
        required=True,
        readonly=True,
        default="pending",
    )
    pulse_score = fields.Float(
        string="Pulse Score",
        readonly=True,
        help="Health score returned by NonaGuard (0–100)",
    )
    modules_count = fields.Integer(
        string="Modules Scanned",
        readonly=True,
    )
    users_count = fields.Integer(
        string="Active Users",
        readonly=True,
    )
    custom_modules_count = fields.Integer(
        string="Custom Modules",
        readonly=True,
        help="Number of custom / third-party modules detected",
    )
    warnings_count = fields.Integer(
        string="Warnings",
        readonly=True,
        help="Number of warnings (security, deprecation, etc.)",
    )
    duration = fields.Float(
        string="Duration (s)",
        readonly=True,
        help="Time taken to complete the sync in seconds",
    )
    error_message = fields.Text(
        string="Error Details",
        readonly=True,
    )
    summary = fields.Text(
        string="Summary",
        readonly=True,
        help="Human-readable summary of the sync",
    )
