# -*- coding: utf-8 -*-
# Part of NonaGuard. See LICENSE file for full copyright and licensing details.

from . import controllers
from . import models
from . import wizards


def _as_env(env_or_cr, registry=None):
    """Normalize post/uninstall hook arguments across Odoo versions."""
    if hasattr(env_or_cr, "registry") and hasattr(env_or_cr, "cr"):
        return env_or_cr
    from odoo import api, SUPERUSER_ID
    return api.Environment(env_or_cr, SUPERUSER_ID, {})


def _clear_runtime_caches(env):
    """Best-effort cache reset compatible with multiple Odoo versions."""
    try:
        if hasattr(env, "invalidate_all"):
            env.invalidate_all()
    except Exception:
        pass

    try:
        clear_fn = getattr(env.registry, "clear_caches", None)
        if callable(clear_fn):
            clear_fn()
    except Exception:
        pass


def _post_init_hook(env_or_cr, registry=None):
    """Initialize NonaGuard parameters and clear caches after install.

    In Odoo 15, inherited settings views sometimes require a cache
    refresh to become visible after module installation.
    """
    env = _as_env(env_or_cr, registry=registry)
    # Invalidate caches to ensure the new settings view is picked up
    _clear_runtime_caches(env)
    # Reset the settings view so new app_settings_block entries appear
    try:
        env['ir.ui.view'].sudo().clear_caches()
    except Exception:
        pass

    ICP = env["ir.config_parameter"].sudo()

    # Ensure critical system parameters exist with sane defaults
    _defaults = {
        "nonaguard.enabled": "False",
        "nonaguard.sync_frequency": "manual",
        "nonaguard.auto_sync_enabled": "False",
        "nonaguard.consecutive_failures": "0",
        "nonaguard.last_sync_status": "",
        "nonaguard.last_sync_error": "",
    }
    for key, default_val in _defaults.items():
        if not ICP.get_param(key):
            ICP.set_param(key, default_val)

    # Sanitize legacy sync_frequency values (e.g. '6') to prevent ValueError
    valid = {"manual", "daily", "weekly", "monthly"}
    raw = ICP.get_param("nonaguard.sync_frequency", "manual")
    if raw and raw not in valid:
        ICP.set_param("nonaguard.sync_frequency", "manual")

    # Verify cron jobs exist — recreate if missing after partial install/restore
    import logging
    _logger = logging.getLogger(__name__)
    _cron_defs = {
        "nonaguard_connector.ir_cron_nonaguard_sync": {
            "name": "NonaGuard: Sync Health Data",
            "model_id": env.ref("nonaguard_connector.model_nonaguard_connector", raise_if_not_found=False),
            "state": "code",
            "code": "model.collect_and_push()",
            "interval_number": 24,
            "interval_type": "hours",
            "active": False,
        },
        "nonaguard_connector.ir_cron_nonaguard_heartbeat": {
            "name": "NonaGuard: Heartbeat",
            "model_id": env.ref("nonaguard_connector.model_nonaguard_connector", raise_if_not_found=False),
            "state": "code",
            "code": "model.send_heartbeat()",
            "interval_number": 2,
            "interval_type": "minutes",
            "active": True,
        },
        "nonaguard_connector.ir_cron_nonaguard_cleanup": {
            "name": "NonaGuard: Cleanup Old Records",
            "model_id": env.ref("nonaguard_connector.model_nonaguard_connector", raise_if_not_found=False),
            "state": "code",
            "code": "model.cleanup_old_data()",
            "interval_number": 1,
            "interval_type": "days",
            "active": True,
        },
    }
    for cron_ref, cron_vals in _cron_defs.items():
        if not env.ref(cron_ref, raise_if_not_found=False):
            _logger.warning("NonaGuard post_init: missing cron %s — recreating", cron_ref)
            try:
                model_id = cron_vals.pop("model_id", None)
                if model_id:
                    cron_vals["model_id"] = model_id.id
                env["ir.cron"].sudo().create(cron_vals)
                _logger.info("NonaGuard post_init: recreated cron %s", cron_ref)
            except Exception as exc:
                _logger.error("NonaGuard post_init: failed to recreate cron %s: %s", cron_ref, exc)

    # Enforce on-demand mode for existing installations (noupdate XML does not
    # modify already-created crons). Keep heartbeat active for action polling.
    try:
        sync_cron = env.ref("nonaguard_connector.ir_cron_nonaguard_sync", raise_if_not_found=False)
        if sync_cron:
            sync_cron.sudo().write({"active": False, "interval_number": 24, "interval_type": "hours"})
        hb_cron = env.ref("nonaguard_connector.ir_cron_nonaguard_heartbeat", raise_if_not_found=False)
        if hb_cron:
            hb_cron.sudo().write({"active": True, "interval_number": 2, "interval_type": "minutes"})
        ICP.set_param("nonaguard.sync_frequency", "manual")
        ICP.set_param("nonaguard.auto_sync_enabled", "0")
    except Exception as exc:
        _logger.warning("NonaGuard post_init: failed enforcing on-demand cron mode: %s", exc)

    # Register first-run setup wizard as an ir.actions.todo so Odoo shows the
    # "Setup NonaGuard" step automatically when the admin visits Settings.
    # Only create it if the connector is not already configured (fresh installs).
    try:
        already_configured = bool(ICP.get_param("nonaguard.api_token_enc"))
        if not already_configured:
            wizard_action = env.ref(
                "nonaguard_connector.action_nonaguard_setup_wizard",
                raise_if_not_found=False,
            )
            if wizard_action:
                existing_todo = env["ir.actions.todo"].sudo().search(
                    [("action_id", "=", wizard_action.id)], limit=1
                )
                if not existing_todo:
                    env["ir.actions.todo"].sudo().create({
                        "action_id": wizard_action.id,
                        "state": "open",
                        "name": "Set up NonaGuard — paste your API token to activate monitoring",
                    })
                    _logger.info("NonaGuard post_init: registered setup wizard as ir.actions.todo")
    except Exception as exc:
        _logger.warning("NonaGuard post_init: could not register setup todo: %s", exc)


def _uninstall_hook(env_or_cr, registry=None):
    """Clean up all NonaGuard data on module uninstall."""
    import logging
    _logger = logging.getLogger(__name__)

    env = _as_env(env_or_cr, registry=registry)

    # Deactivate cron jobs first (prevent execution during cleanup)
    _cron_refs = [
        "nonaguard_connector.ir_cron_nonaguard_sync",
        "nonaguard_connector.ir_cron_nonaguard_heartbeat",
        "nonaguard_connector.ir_cron_nonaguard_cleanup",
    ]
    for cron_ref in _cron_refs:
        try:
            cron = env.ref(cron_ref, raise_if_not_found=False)
            if cron:
                cron.active = False
        except Exception as exc:
            _logger.debug("NonaGuard uninstall: could not deactivate %s: %s", cron_ref, exc)

    # Delete all scan and log records
    for model_name in ("nonaguard.scan", "nonaguard.log"):
        try:
            records = env[model_name].sudo().search([])
            if records:
                records.unlink()
        except Exception as exc:
            _logger.debug("NonaGuard uninstall: could not clean %s: %s", model_name, exc)

    # Remove any pending setup todo so it doesn't linger after uninstall
    try:
        wizard_action = env.ref(
            "nonaguard_connector.action_nonaguard_setup_wizard",
            raise_if_not_found=False,
        )
        if wizard_action:
            env["ir.actions.todo"].sudo().search(
                [("action_id", "=", wizard_action.id)]
            ).unlink()
    except Exception as exc:
        _logger.debug("NonaGuard uninstall: could not remove setup todo: %s", exc)

    # Warn about API token deletion — user will need to re-enter it on reinstall
    _logger.warning(
        "NonaGuard uninstall: Removing ALL nonaguard.% system parameters "
        "(including API token). You will need to re-enter the connector "
        "token if you reinstall the module."
    )

    # Delete all system parameters
    try:
        env["ir.config_parameter"].sudo().search(
            [("key", "=like", "nonaguard.%")]
        ).unlink()
    except Exception as exc:
        _logger.error("NonaGuard uninstall: could not remove system parameters: %s", exc)
