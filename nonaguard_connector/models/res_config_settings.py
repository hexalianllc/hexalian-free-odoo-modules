# -*- coding: utf-8 -*-
# Part of NonaGuard. See LICENSE file for full copyright and licensing details.

"""
NonaGuard Settings — extends ``res.config.settings`` with NonaGuard
configuration fields and actions.
"""

import logging

from odoo import fields, models, api

_logger = logging.getLogger(__name__)


class ResConfigSettings(models.TransientModel):
    _inherit = "res.config.settings"

    # ── Connection ────────────────────────────────────────────
    nonaguard_api_token = fields.Char(
        string="NonaGuard API Token",
        config_parameter="nonaguard.api_token",
        help="Paste your API token from nonaguard.com/dashboard/settings",
    )
    nonaguard_instance_id = fields.Char(
        string="Instance ID",
        config_parameter="nonaguard.instance_id",
        readonly=True,
        help="Auto-assigned after first sync with NonaGuard",
    )
    nonaguard_enabled = fields.Boolean(
        string="Enable NonaGuard Sync",
        config_parameter="nonaguard.enabled",
        default=False,
    )
    nonaguard_api_url = fields.Char(
        string="API URL",
        config_parameter="nonaguard.api_url",
        help="Override the NonaGuard API endpoint (for self-hosted or staging). "
        "Leave blank to use the default (api.nonaguard.com).",
    )

    # ── Computed state ────────────────────────────────────────
    nonaguard_api_token_set = fields.Boolean(
        string="API Token Configured",
        compute="_compute_nonaguard_api_token_set",
    )

    @api.depends("nonaguard_api_token")
    def _compute_nonaguard_api_token_set(self):
        for rec in self:
            rec.nonaguard_api_token_set = bool(
                rec.nonaguard_api_token and rec.nonaguard_api_token.strip()
            )

    # ── Sync ──────────────────────────────────────────────────
    nonaguard_sync_frequency = fields.Selection(
        [
            ("manual", "Manual only"),
            ("1h", "Every hour"),
            ("6h", "Every 6 hours"),
            ("12h", "Every 12 hours"),
            ("daily", "Daily"),
            ("weekly", "Weekly"),
            ("monthly", "Monthly"),
        ],
        string="Sync Frequency",
        config_parameter="nonaguard.sync_frequency",
        default="manual",
        help="Manual: sync only when you click 'Sync Now'. "
             "Other options set the automatic sync interval.",
    )
    nonaguard_auto_sync_enabled = fields.Boolean(
        string="Enable Automatic Sync",
        config_parameter="nonaguard.auto_sync_enabled",
        default=False,
        help="When disabled, data will only be synced when you manually trigger a scan from the NonaGuard dashboard.",
    )

    # ── Environment Context ──────────────────────────────────
    nonaguard_environment = fields.Selection(
        [
            ("production", "Production"),
            ("staging", "Staging"),
            ("development", "Development"),
        ],
        string="Environment Type",
        config_parameter="nonaguard.environment",
        default="production",
        help="Set the environment type so NonaGuard can calibrate severity levels correctly. "
             "Staging/development environments suppress false positives for debug mode, "
             "missing backups, and similar findings that are acceptable outside production.",
    )
    nonaguard_internet_facing = fields.Boolean(
        string="Instance is Internet-Facing",
        config_parameter="nonaguard.internet_facing",
        default=True,
        help="Is this Odoo instance accessible from the public internet? "
             "Disable for internal/intranet-only instances — affects severity of "
             "database listing (list_db) and reverse proxy findings.",
    )

    _VALID_SYNC_FREQUENCIES = {"manual", "1h", "6h", "12h", "daily", "weekly", "monthly"}

    @staticmethod
    def _param_to_bool(value, default=False):
        """Convert ir.config_parameter string values to a real bool."""
        if value is None:
            return default
        return str(value).strip().lower() in ("1", "true", "yes", "on")

    @api.model
    def get_values(self):
        """Sanitize legacy sync_frequency before ORM reads it."""
        res = super().get_values()
        ICP = self.env["ir.config_parameter"].sudo()
        raw = ICP.get_param("nonaguard.sync_frequency", "manual")
        if raw and raw not in self._VALID_SYNC_FREQUENCIES:
            _logger.info(
                "NonaGuard: migrating legacy sync_frequency %r → 'manual'", raw,
            )
            ICP.set_param("nonaguard.sync_frequency", "manual")
        res.update(
            nonaguard_enabled=self._param_to_bool(
                ICP.get_param("nonaguard.enabled", default="0"),
                default=False,
            ),
            nonaguard_auto_sync_enabled=self._param_to_bool(
                ICP.get_param("nonaguard.auto_sync_enabled", default="1"),
                default=True,
            ),
            nonaguard_internet_facing=self._param_to_bool(
                ICP.get_param("nonaguard.internet_facing", default="1"),
                default=True,
            ),
        )
        return res

    def set_values(self):
        """Override to validate config and apply sync frequency."""
        res = super().set_values()
        ICP = self.env["ir.config_parameter"].sudo()

        # Persist booleans explicitly to avoid string truthiness edge cases.
        ICP.set_param("nonaguard.enabled", "1" if self.nonaguard_enabled else "0")
        ICP.set_param(
            "nonaguard.auto_sync_enabled",
            "1" if self.nonaguard_auto_sync_enabled else "0",
        )
        ICP.set_param(
            "nonaguard.internet_facing",
            "1" if self.nonaguard_internet_facing else "0",
        )

        # Validate configuration and log any issues
        issues = (
            self.env["nonaguard.collector"].sudo().validate_configuration()
        )
        for issue in issues:
            if issue["level"] == "error":
                _logger.warning(
                    "NonaGuard config issue (%s): %s",
                    issue["field"], issue["message"],
                )

        self._apply_sync_frequency()
        return res

    def _apply_sync_frequency(self):
        """Enforce on-demand-only mode (scheduled sync cron stays disabled)."""

        cron = self.env.ref(
            "nonaguard_connector.ir_cron_nonaguard_sync",
            raise_if_not_found=False,
        )
        if not cron:
            return

        updates = {"active": False}
        if updates:
            cron.sudo().write(updates)

        ICP = self.env["ir.config_parameter"].sudo()
        ICP.set_param("nonaguard.sync_frequency", "manual")
        ICP.set_param("nonaguard.auto_sync_enabled", "0")

    @api.model
    def _apply_sync_frequency_direct(self, freq):
        """Apply a sync frequency directly (called from heartbeat handler).

        Unlike ``_apply_sync_frequency()``, this reads the frequency from
        the argument rather than from the transient settings record.
        Used when the SaaS dashboard pushes a frequency override via heartbeat.
        """
        cron = self.env.ref(
            "nonaguard_connector.ir_cron_nonaguard_sync",
            raise_if_not_found=False,
        )
        if not cron:
            return

        updates = {"active": False}
        if updates:
            cron.sudo().write(updates)

        ICP = self.env["ir.config_parameter"].sudo()
        ICP.set_param("nonaguard.sync_frequency", "manual")
        ICP.set_param("nonaguard.auto_sync_enabled", "0")

    # ── Computed Status ──────────────────────────────────────
    nonaguard_odoo_status = fields.Char(
        string="Odoo Connection Status",
        compute="_compute_odoo_status",
        help="Derived from the last heartbeat timestamp. Green = Odoo is actively " 
             "communicating with NonaGuard (seen <30 min ago).",
    )

    @api.depends("nonaguard_last_heartbeat")
    def _compute_odoo_status(self):
        """Derive an Odoo liveness status from the last heartbeat timestamp."""
        ICP = self.env["ir.config_parameter"].sudo()
        raw = ICP.get_param("nonaguard.last_heartbeat", "")
        enabled = self._param_to_bool(ICP.get_param("nonaguard.enabled", "0"))
        if not enabled:
            for rec in self:
                rec.nonaguard_odoo_status = "⚪ Connector disabled"
            return
        if not raw:
            for rec in self:
                rec.nonaguard_odoo_status = "⚪ No heartbeat yet — connector may not be installed"
            return
        try:
            last_hb = fields.Datetime.from_string(raw)
            age_minutes = (fields.Datetime.now() - last_hb).total_seconds() / 60
            if age_minutes < 30:
                status = "🟢 Online (%.0f min ago)" % age_minutes
            elif age_minutes < 120:
                status = "🟡 Delayed — last seen %.0f min ago" % age_minutes
            else:
                status = "🔴 Offline — last seen %.0f min ago" % age_minutes
        except Exception:
            status = "⚪ Unknown"
        for rec in self:
            rec.nonaguard_odoo_status = status

    @api.onchange("nonaguard_api_token")
    def _onchange_nonaguard_api_token(self):
        """Clear stored instance_id when the token changes.

        The instance_id is bound to the old token/instance. Keeping the old
        value after a token change causes ANTI_SPOOF 403 errors because the
        new token points to a different (or no) instance. Clearing it allows
        the backend to assign a fresh instance_id on the next sync.
        """
        ICP = self.env["ir.config_parameter"].sudo()
        old_token = ICP.get_param("nonaguard.api_token", "")
        # Only clear if the token actually changed (avoid clearing on view load)
        new_token = self.nonaguard_api_token or ""
        if old_token and new_token and old_token != new_token:
            ICP.set_param("nonaguard.instance_id", "")
            _logger.info(
                "NonaGuard: API token changed — cleared nonaguard.instance_id "
                "to force re-registration with new token."
            )

    def action_reset_instance_id(self):
        """Manually clear the stored instance ID (use after re-adding an instance)."""
        ICP = self.env["ir.config_parameter"].sudo()
        ICP.set_param("nonaguard.instance_id", "")
        ICP.set_param("nonaguard.sync_lock_ts", "")
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": "NonaGuard",
                "message": "Instance ID cleared. The next sync will register this Odoo instance again.",
                "sticky": False,
                "type": "success",
            },
        }

    # ── Status ────────────────────────────────────────────────
    nonaguard_last_sync = fields.Datetime(
        string="Last Data Sync",
        config_parameter="nonaguard.last_sync",
        readonly=True,
    )
    nonaguard_last_sync_status = fields.Selection(
        [
            ("success", "✓ Success"),
            ("error", "✗ Error"),
        ],
        string="Last Sync Status",
        config_parameter="nonaguard.last_sync_status",
        readonly=True,
    )
    nonaguard_last_pulse_score = fields.Char(
        string="Last Pulse Score",
        config_parameter="nonaguard.last_pulse_score",
        readonly=True,
    )
    nonaguard_last_heartbeat = fields.Datetime(
        string="Last Heartbeat",
        config_parameter="nonaguard.last_heartbeat",
        readonly=True,
    )
    nonaguard_last_grade = fields.Char(
        string="Last Grade",
        config_parameter="nonaguard.last_grade",
        readonly=True,
    )
    nonaguard_consecutive_failures = fields.Char(
        string="Consecutive Failures",
        config_parameter="nonaguard.consecutive_failures",
        readonly=True,
    )
    nonaguard_last_sync_status_detail = fields.Char(
        string="Sync Status Detail",
        config_parameter="nonaguard.last_sync_status_detail",
        readonly=True,
        help="Detailed status message including circuit breaker state.",
    )
    nonaguard_last_sync_error = fields.Char(
        string="Last Sync Error",
        config_parameter="nonaguard.last_sync_error",
        readonly=True,
    )

    # ── Actions ───────────────────────────────────────────────

    def action_nonaguard_sync_now(self):
        """Manually trigger a full sync to NonaGuard."""
        # Reset circuit breaker AND stuck sync lock on manual trigger.
        # A manual sync must always proceed regardless of any crashed lock.
        ICP = self.env["ir.config_parameter"].sudo()
        ICP.set_param("nonaguard.consecutive_failures", "0")
        ICP.set_param("nonaguard.last_sync_status_detail", "")
        ICP.set_param("nonaguard.sync_lock_ts", "")  # Force-clear any stuck lock
        try:
            self.env.cr.execute("SELECT pg_advisory_unlock(%s)", (7483920,))
        except Exception:
            pass
        self.env["nonaguard.collector"].sudo().with_context(
            nonaguard_manual_trigger=True
        ).collect_and_push()
        # Immediately ping heartbeat after manual sync so SaaS can deliver
        # pending trigger_scan actions (hybrid mode) and refresh heartbeat status.
        try:
            self.env["nonaguard.collector"].sudo().send_heartbeat()
        except Exception:
            pass
        ICP = self.env["ir.config_parameter"].sudo()
        last_status = ICP.get_param("nonaguard.last_sync_status", "error")
        if last_status == "success":
            msg = "Sync triggered successfully. Check Scan History for results."
            msg_type = "success"
        else:
            # Pull the latest scan error for a useful message
            try:
                last_scan = self.env["nonaguard.scan"].sudo().search(
                    [("status", "=", "error")], order="create_date desc", limit=1,
                )
                error_detail = last_scan.error_message if last_scan else ""
            except Exception:
                error_detail = ""
            msg = error_detail or "Sync failed. Check the Activity Log for details."
            msg_type = "warning"
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": "NonaGuard",
                "message": msg,
                "sticky": msg_type != "success",
                "type": msg_type,
            },
        }

    def action_nonaguard_test_connection(self):
        """Test the connection to NonaGuard SaaS."""
        result = self.env["nonaguard.collector"].sudo().test_connection()

        msg_type = "success" if result.get("status") == "ok" else "warning"
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": "NonaGuard — Connection Test",
                "message": result.get("message", "Test completed."),
                "sticky": False,
                "type": msg_type,
            },
        }


    def _action_token_guard(self):
        """Validate the API token against the SaaS before running any scan action.

        Returns a display_notification action dict if the token is invalid,
        or ``None`` if the token is valid and the action should proceed.
        """
        result = self.env["nonaguard.collector"].sudo().test_connection()
        if result.get("status") != "ok":
            return {
                "type": "ir.actions.client",
                "tag": "display_notification",
                "params": {
                    "title": "NonaGuard — Invalid Token",
                    "message": (
                        "Token validation failed — please fix your API token before "
                        "running scans.\n\n" + result.get("message", "Unknown error.")
                    ),
                    "sticky": True,
                    "type": "danger",
                },
            }
        return None

    def action_nonaguard_run_diagnostics(self):
        """Run local diagnostics and show results."""
        guard = self._action_token_guard()
        if guard:
            return guard
        result = self.env["nonaguard.collector"].sudo().run_diagnostics()
        checks = result.get("checks", [])

        errors = [c for c in checks if c["status"] == "error"]
        warnings = [c for c in checks if c["status"] == "warning"]

        if errors:
            summary = "Diagnostics found issues:\n" + "\n".join(
                f"✗ {c['name']}: {c['message']}" for c in errors
            )
            msg_type = "danger"
        elif warnings:
            summary = "Diagnostics completed with warnings:\n" + "\n".join(
                f"⚠ {c['name']}: {c['message']}" for c in warnings
            )
            msg_type = "warning"
        else:
            summary = f"All {len(checks)} checks passed."
            msg_type = "success"

        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": f"NonaGuard — Diagnostics ({result.get('duration', '?')}s)",
                "message": summary,
                "sticky": msg_type != "success",
                "type": msg_type,
            },
        }

    def action_nonaguard_open_dashboard(self):
        """Open the NonaGuard SaaS dashboard in a new tab."""
        ICP = self.env["ir.config_parameter"].sudo()
        instance_id = ICP.get_param("nonaguard.instance_id", "")
        base_url = "https://nonaguard.com"
        if instance_id:
            url = f"{base_url}/dashboard/instance/{instance_id}"
        else:
            url = f"{base_url}/dashboard"
        return {
            "type": "ir.actions.act_url",
            "url": url,
            "target": "new",
        }

    def action_nonaguard_view_logs(self):
        """Open the NonaGuard activity log."""
        return {
            "type": "ir.actions.act_window",
            "name": "NonaGuard Activity Log",
            "res_model": "nonaguard.log",
            "view_mode": "tree,form",
            "context": {"create": False},
        }

    def action_nonaguard_run_compliance(self):
        """Run a compliance checklist and show results."""
        guard = self._action_token_guard()
        if guard:
            return guard
        checks = self.env["nonaguard.collector"].sudo()._collect_compliance_checklist()
        passed = sum(1 for c in checks if c.get("status") == "pass")
        total = len(checks)
        failed_critical = [c for c in checks if c.get("status") == "fail" and c.get("severity") == "critical"]

        if failed_critical:
            summary = (
                f"Compliance: {passed}/{total} checks passed.\n"
                + "Critical failures:\n"
                + "\n".join(f"✗ {c['name']}: {c['current_value']}" for c in failed_critical)
            )
            msg_type = "danger"
        elif passed < total:
            summary = f"Compliance: {passed}/{total} checks passed (some warnings)."
            msg_type = "warning"
        else:
            summary = f"All {total} compliance checks passed."
            msg_type = "success"

        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": "NonaGuard — Compliance Check",
                "message": summary,
                "sticky": msg_type != "success",
                "type": msg_type,
            },
        }

    def action_nonaguard_check_upgrade_readiness(self):
        """Check upgrade readiness and show results."""
        guard = self._action_token_guard()
        if guard:
            return guard
        result = self.env["nonaguard.collector"].sudo()._assess_upgrade_readiness()
        score = result.get("readiness_score", 0)
        target = result.get("target_version", "?")

        summary = (
            f"Upgrade to {target}: Score {score}/100\n"
            f"{result.get('recommendation', '')}\n"
            f"Blocking modules: {len(result.get('blocking_modules', []))}, "
            f"Custom modules: {result.get('custom_modules_count', 0)}\n"
            f"Estimated effort: ~{result.get('estimated_effort_hours', 0)} hours"
        )
        msg_type = "success" if score >= 80 else "warning" if score >= 50 else "danger"

        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": "NonaGuard — Upgrade Readiness",
                "message": summary,
                "sticky": msg_type != "success",
                "type": msg_type,
            },
        }

    def action_nonaguard_validate_config(self):
        """Validate configuration and show any issues."""
        issues = (
            self.env["nonaguard.collector"].sudo().validate_configuration()
        )
        if not issues:
            return {
                "type": "ir.actions.client",
                "tag": "display_notification",
                "params": {
                    "title": "NonaGuard — Configuration",
                    "message": "Configuration looks good — no issues found.",
                    "sticky": False,
                    "type": "success",
                },
            }
        lines = []
        for issue in issues:
            icon = "✗" if issue["level"] == "error" else "⚠"
            lines.append(f"{icon} {issue['message']}")
        msg_type = (
            "danger" if any(i["level"] == "error" for i in issues) else "warning"
        )
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": "NonaGuard — Configuration Issues",
                "message": "\n".join(lines),
                "sticky": True,
                "type": msg_type,
            },
        }
