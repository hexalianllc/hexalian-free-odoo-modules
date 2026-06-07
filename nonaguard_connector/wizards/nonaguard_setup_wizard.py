# -*- coding: utf-8 -*-
import logging
import requests

from odoo import api, fields, models, _
from odoo.exceptions import UserError

_logger = logging.getLogger(__name__)

NONAGUARD_API_DEFAULT = "https://api.nonaguard.com/api/v1"


class NonaguardSetupWizard(models.TransientModel):
    _name = "nonaguard.setup.wizard"
    _description = "NonaGuard Setup Wizard"

    # ── Step tracking ────────────────────────────────────────
    state = fields.Selection(
        [
            ("token", "Paste Token"),
            ("test", "Test Connection"),
            ("done", "Activate"),
        ],
        default="token",
        readonly=True,
    )

    # ── Step 1 fields ────────────────────────────────────────
    api_token = fields.Char(
        string="API Token",
        help="Paste the token from your NonaGuard dashboard → Settings → API Token.",
    )
    api_url = fields.Char(
        string="API URL",
        default=NONAGUARD_API_DEFAULT,
        help="Only change if you use a self-hosted NonaGuard backend.",
    )

    # ── Step 2 fields (read-only results) ────────────────────
    connection_ok = fields.Boolean(readonly=True)
    connection_message = fields.Text(string="Connection Result", readonly=True)
    instance_name = fields.Char(string="Instance Name (from server)", readonly=True)

    # ── Actions ──────────────────────────────────────────────

    def action_test_connection(self):
        """Step 1 → 2: validate the token against the NonaGuard API."""
        self.ensure_one()
        token = (self.api_token or "").strip()
        if not token:
            raise UserError(_("Please paste your API token first."))

        url = (self.api_url or NONAGUARD_API_DEFAULT).rstrip("/")
        test_endpoint = f"{url}/collector/heartbeat"

        try:
            resp = requests.post(
                test_endpoint,
                json={
                    "instance_id": "",
                    "odoo_version": "test",
                    "connector_version": "setup_wizard",
                    "active_users": 0,
                },
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                timeout=15,
            )
            if resp.status_code in (200, 201):
                data = resp.json() if resp.content else {}
                self.write({
                    "state": "test",
                    "connection_ok": True,
                    "connection_message": _(
                        "Connection successful! Server responded with status %s."
                    ) % resp.status_code,
                    "instance_name": data.get("instance_name", ""),
                })
            elif resp.status_code == 401:
                self.write({
                    "state": "test",
                    "connection_ok": False,
                    "connection_message": _(
                        "Authentication failed (401). Please verify your token is correct "
                        "and has not expired."
                    ),
                })
            elif resp.status_code == 403:
                self.write({
                    "state": "test",
                    "connection_ok": False,
                    "connection_message": _(
                        "Access denied (403). Your plan may not include the connector plugin, "
                        "or the token does not have push permissions."
                    ),
                })
            else:
                self.write({
                    "state": "test",
                    "connection_ok": False,
                    "connection_message": _(
                        "Unexpected response: HTTP %s — %s"
                    ) % (resp.status_code, (resp.text or "")[:200]),
                })
        except requests.ConnectionError:
            self.write({
                "state": "test",
                "connection_ok": False,
                "connection_message": _(
                    "Could not connect to %s. Check your network and firewall settings."
                ) % url,
            })
        except requests.Timeout:
            self.write({
                "state": "test",
                "connection_ok": False,
                "connection_message": _(
                    "Connection timed out after 15 seconds. The server may be unreachable."
                ),
            })
        except Exception as exc:
            _logger.exception("Setup wizard connection test failed")
            self.write({
                "state": "test",
                "connection_ok": False,
                "connection_message": _("Error: %s") % str(exc)[:300],
            })

        return self._reopen()

    def action_activate(self):
        """Step 2 → 3: save token, enable sync, trigger first collection."""
        self.ensure_one()
        if not self.connection_ok:
            raise UserError(_(
                "Cannot activate — the connection test did not pass. "
                "Go back and fix the issue first."
            ))

        ICP = self.env["ir.config_parameter"].sudo()
        token = (self.api_token or "").strip()
        url = (self.api_url or NONAGUARD_API_DEFAULT).rstrip("/")

        # Save configuration
        collector = self.env["nonaguard.collector"].sudo()
        collector._set_token(token)
        ICP.set_param("nonaguard.api_url", url)
        ICP.set_param("nonaguard.enabled", "True")

        # Trigger first data collection in background
        try:
            collector.collect_and_push()
            sync_msg = _("First data sync completed successfully!")
        except Exception as exc:
            _logger.warning("First sync after setup failed: %s", exc)
            sync_msg = _(
                "Setup saved. First sync will run automatically on the next cron cycle."
            )

        self.write({
            "state": "done",
            "connection_message": sync_msg,
        })
        return self._reopen()

    def action_back_to_token(self):
        """Go back to step 1."""
        self.ensure_one()
        self.write({"state": "token"})
        return self._reopen()

    # ── Helpers ───────────────────────────────────────────────

    def _reopen(self):
        """Return an action that re-opens this wizard record."""
        return {
            "type": "ir.actions.act_window",
            "res_model": self._name,
            "res_id": self.id,
            "view_mode": "form",
            "target": "new",
        }
