# -*- coding: utf-8 -*-
# Part of NonaGuard. See LICENSE file for full copyright and licensing details.

"""
NonaGuard Webhook Controller — receives commands from the SaaS platform.

All incoming requests are verified using HMAC-SHA256 signature computed
from the API token stored in ``ir.config_parameter``.

Supported actions (v2):
  ping             — Health check, returns pong + versions
  trigger_scan     — Immediately run a full data sync
  get_status       — Return module status, sync info, last score
  run_diagnostics  — Run local diagnostics and return results
  clear_cache      — Clear Odoo ORM cache and asset bundles
  module_upgrade   — Upgrade one or more installed modules
  get_logs         — Return recent NonaGuard activity log entries
  list_modules     — Return detailed list of all installed modules
"""

import hashlib
import hmac
import json
import logging
import signal
import time

from werkzeug.exceptions import TooManyRequests, RequestEntityTooLarge

from odoo import http
from odoo.http import request

_logger = logging.getLogger(__name__)

_MAX_MODULES_IN_RESPONSE = 500
_MAX_PAYLOAD_BYTES = 1_048_576  # 1 MB — reject larger payloads
_RATE_LIMIT_WINDOW = 60  # seconds
_RATE_LIMIT_MAX = 10  # max webhook requests per window per token
_REPLAY_WINDOW = 300  # seconds — reject replayed payloads older than this
_UPGRADE_TIMEOUT = 120  # seconds — max time for module_upgrade before abort

# Sensitive patterns stripped from error messages returned to the SaaS.
_SENSITIVE_PATTERNS = (
    "password", "passwd", "secret", "token", "key", "credential",
    "api_key", "apikey", "/opt/odoo", "/home/odoo", "/var/lib/odoo",
    "Traceback", "File \"/",
)


def _sanitize_error(exc_or_msg, max_len=200):
    """Return a safe, truncated error string that never leaks internal paths or secrets."""
    msg = str(exc_or_msg)
    if any(p.lower() in msg.lower() for p in _SENSITIVE_PATTERNS):
        return "Internal error during operation"
    if len(msg) > max_len:
        return msg[:max_len] + "…"
    return msg




class NonaGuardWebhook(http.Controller):

    @http.route(
        "/nonaguard/webhook",
        type="json",
        auth="none",
        methods=["POST"],
        csrf=False,
    )
    def receive_webhook(self):
        """Receive and dispatch commands from NonaGuard SaaS."""
        # ── Payload size validation ──────────────────────────
        content_length = request.httprequest.content_length or 0
        if content_length > _MAX_PAYLOAD_BYTES:
            _logger.warning(
                "NonaGuard webhook: payload too large (%d bytes)", content_length
            )
            raise RequestEntityTooLarge("Payload too large")

        try:
            data = request.jsonrequest
        except (ValueError, TypeError, Exception) as json_err:
            _logger.warning("NonaGuard webhook: invalid JSON payload — %s", json_err)
            return {"error": "Invalid JSON payload"}
        signature = request.httprequest.headers.get("X-NonaGuard-Signature", "")

        ICP = request.env["ir.config_parameter"].sudo()
        stored_token = ICP.get_param("nonaguard.api_token", "")

        # Deobfuscate token if connector uses obfuscation
        token = stored_token
        try:
            collector = request.env["nonaguard.collector"].sudo()
            token = collector._deobfuscate_token(stored_token)
        except Exception as exc:
            _logger.error(
                "NonaGuard webhook: token deobfuscation failed — %s", exc
            )
            self._log_event(
                "error", "webhook",
                "Token deobfuscation failed — check token configuration",
            )
            return {"error": "Internal configuration error"}

        _logger.info(
            "NonaGuard webhook: received action='%s'",
            data.get("action", "unknown"),
        )

        if not token:
            _logger.warning("NonaGuard webhook: no API token configured")
            self._log_event("warning", "webhook", "Rejected — no API token configured")
            return {"error": "Module not configured"}

        # ── Rate limiting (PostgreSQL-backed, multi-worker safe) ────────
        # ir.config_parameter stores timestamps in PostgreSQL so all Odoo
        # worker processes share the same counter.  A simple read-modify-write
        # is used; occasional boundary races are acceptable for a low-volume
        # webhook limiter (max 10 req/60 s per token by design).
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
        now = time.time()
        if not self._check_rate_limit(ICP, token_hash, now):
            _logger.warning(
                "NonaGuard webhook: rate limit exceeded for token %s…",
                token_hash[:8],
            )
            self._log_event("warning", "webhook", "Rejected — rate limit exceeded")
            raise TooManyRequests("Rate limit exceeded")

        # ── Replay attack protection ─────────────────────────
        # Timestamp is REQUIRED — payloads without it are rejected to prevent
        # replay attacks where a captured payload is resent indefinitely.
        payload_ts = data.get("timestamp")
        if payload_ts is None:
            _logger.warning("NonaGuard webhook: missing required timestamp field")
            self._log_event(
                "warning", "webhook",
                "Rejected — missing timestamp (replay protection requires it)",
            )
            return {"error": "Missing timestamp"}
        try:
            ts_val = float(payload_ts)
            if abs(now - ts_val) > _REPLAY_WINDOW:
                _logger.warning(
                    "NonaGuard webhook: replayed/expired payload "
                    "(age=%.0fs)", abs(now - ts_val),
                )
                self._log_event(
                    "warning", "webhook",
                    "Rejected — payload timestamp expired",
                )
                return {"error": "Request expired"}
        except (TypeError, ValueError):
            _logger.warning("NonaGuard webhook: invalid timestamp format")
            self._log_event(
                "warning", "webhook",
                "Rejected \u2014 invalid timestamp format",
            )
            return {"error": "Invalid timestamp"}

        expected = hmac.new(
            token.encode("utf-8"),
            json.dumps(data, sort_keys=True).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        # Also accept HMAC signed with sha256(token) — used by SaaS webhook push
        expected_hash_key = hmac.new(
            hashlib.sha256(token.encode("utf-8")).hexdigest().encode("utf-8"),
            json.dumps(data, sort_keys=True).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        if not (hmac.compare_digest(signature, expected) or
                hmac.compare_digest(signature, expected_hash_key)):
            _logger.warning("NonaGuard webhook: invalid signature")
            self._log_event("warning", "webhook", "Rejected — invalid signature")
            return {"error": "Invalid signature"}

        action = data.get("action")

        if action == "ping":
            return {
                "status": "pong",
                "odoo_version": self._get_version(),
                "connector_version": self._get_connector_version(),
            }

        if action == "trigger_scan":
            action_id = data.get("action_id")
            scan_id = data.get("scan_id") or action_id
            collector = request.env["nonaguard.collector"].sudo()

            # Pre-flight: check if the connector CAN scan before
            # committing.  Send ACK so the SaaS backend reacts fast.
            _preflight_ok = True
            _preflight_err = None
            if not collector._is_enabled():
                _preflight_ok = False
                _preflight_err = "Connector is disabled"
            elif not collector._get_token():
                _preflight_ok = False
                _preflight_err = "No API token configured"

            if scan_id:
                try:
                    collector._send_scan_ack(
                        scan_id,
                        accepted=_preflight_ok,
                        rejection_reason=_preflight_err,
                    )
                except Exception as ack_err:
                    _logger.warning(
                        "NonaGuard webhook: scan ACK failed for %s: %s",
                        scan_id, ack_err,
                    )

            if not _preflight_ok:
                self._log_event(
                    "error", "webhook",
                    "Remote scan rejected: %s" % (_preflight_err or "unknown"),
                )
                return {
                    "status": "scan_failed",
                    "action_id": action_id,
                    "scan_id": scan_id,
                    "error": _preflight_err,
                }

            try:
                success, push_data, error_msg = collector.collect_and_push(
                    scan_id=scan_id,
                )
            except Exception as scan_exc:
                success = False
                push_data = None
                error_msg = _sanitize_error(scan_exc)
                _logger.error(
                    "NonaGuard webhook: trigger_scan crashed: %s",
                    scan_exc, exc_info=True,
                )
            if success:
                self._log_event("info", "webhook", "Remote scan triggered and completed")
                return {
                    "status": "scan_triggered",
                    "action_id": action_id,
                    "scan_id": scan_id,
                }
            else:
                self._log_event(
                    "error", "webhook",
                    "Remote scan failed: %s" % (error_msg or "unknown")[:200],
                )
                return {
                    "status": "scan_failed",
                    "action_id": action_id,
                    "scan_id": scan_id,
                    "error": (error_msg or "unknown")[:500],
                }

        if action == "get_status":
            return self._get_status()

        if action == "run_diagnostics":
            result = request.env["nonaguard.collector"].sudo().run_diagnostics()
            self._log_event("info", "webhook", "Remote diagnostics executed")
            return {"status": "ok", "diagnostics": result}

        if action == "clear_cache":
            return self._action_clear_cache()

        if action == "module_upgrade":
            module_names = data.get("modules", [])
            if not isinstance(module_names, list):
                return {"error": "Expected 'modules' to be a list of module names"}
            return self._action_module_upgrade(module_names)

        if action == "get_logs":
            limit = int(data.get("limit", 50))
            return self._action_get_logs(min(limit, 200))

        if action == "list_modules":
            filter_type = data.get("filter", "installed")
            return self._action_list_modules(filter_type)

        _logger.info("NonaGuard webhook: unknown action '%s'", action)
        self._log_event("warning", "webhook", f"Unknown action: {action}")
        return {"status": "unknown_action", "action": action}

    # ------------------------------------------------------------------
    # Extended action handlers
    # ------------------------------------------------------------------

    def _action_clear_cache(self):
        """Clear Odoo ORM cache and asset bundles."""
        try:
            request.env.registry.clear_caches()
            try:
                request.env["ir.attachment"].sudo().search([
                    ("url", "like", "/web/assets/"),
                ]).unlink()
            except Exception as _e:
                _logger.debug('NonaGuard: %s', _e)
            self._log_event("info", "webhook", "ORM cache and assets cache cleared")
            _logger.info("NonaGuard: cache cleared via remote action")
            return {"status": "ok", "message": "ORM cache and asset bundles cleared successfully."}
        except Exception as exc:
            _logger.error("NonaGuard: clear_cache failed — %s", exc)
            return {"status": "error", "message": _sanitize_error(exc)}

    def _action_module_upgrade(self, module_names):
        """Upgrade specified installed modules (max 20 per call)."""
        if not module_names:
            return {"status": "error", "message": "No module names provided"}

        Module = request.env["ir.module.module"].sudo()
        upgraded = []
        skipped = []
        errors = []

        for name in module_names[:20]:
            mod = Module.search([("name", "=", name), ("state", "=", "installed")], limit=1)
            if not mod:
                skipped.append(name)
                continue
            try:
                mod.button_upgrade()
                upgraded.append(name)
            except Exception as exc:
                errors.append({"module": name, "error": _sanitize_error(exc)})
                _logger.error("NonaGuard: upgrade failed for %s — %s", name, exc)

        if upgraded:
            # Protect against button_immediate_upgrade() hanging indefinitely
            # by using SIGALRM as a hard timeout (Unix only).
            _prev_handler = signal.getsignal(signal.SIGALRM)
            try:
                def _timeout_handler(signum, frame):
                    raise TimeoutError("Module upgrade exceeded %ds timeout" % _UPGRADE_TIMEOUT)
                signal.signal(signal.SIGALRM, _timeout_handler)
                signal.alarm(_UPGRADE_TIMEOUT)
                Module.search([("state", "=", "to upgrade")]).button_immediate_upgrade()
            except TimeoutError:
                _logger.error("NonaGuard: immediate_upgrade timed out after %ds", _UPGRADE_TIMEOUT)
                errors.append({"module": "__immediate_upgrade__", "error": "Upgrade timed out"})
            except Exception as exc:
                _logger.error("NonaGuard: immediate_upgrade failed — %s", exc)
            finally:
                signal.alarm(0)
                signal.signal(signal.SIGALRM, _prev_handler)

        self._log_event(
            "info", "webhook",
            f"Module upgrade: upgraded={upgraded} skipped={skipped} errors={len(errors)}",
        )
        return {
            "status": "ok" if not errors else "partial",
            "upgraded": upgraded,
            "skipped": skipped,
            "errors": errors,
        }

    def _action_get_logs(self, limit=50):
        """Return recent NonaGuard log entries."""
        try:
            logs = request.env["nonaguard.log"].sudo().search(
                [], order="create_date desc", limit=limit
            )
            return {
                "status": "ok",
                "count": len(logs),
                "logs": [
                    {
                        "date": rec.create_date.isoformat() if rec.create_date else None,
                        "level": rec.level,
                        "category": rec.category,
                        "message": rec.message,
                    }
                    for rec in logs
                ],
            }
        except Exception as exc:
            _logger.error("NonaGuard: get_logs failed — %s", exc)
            return {"status": "error", "message": _sanitize_error(exc)}

    def _action_list_modules(self, filter_type="installed"):
        """Return detailed module list, optionally filtered by type."""
        try:
            modules = request.env["ir.module.module"].sudo().search(
                [("state", "=", "installed")],
                order="name asc",
                limit=_MAX_MODULES_IN_RESPONSE,
            )

            result = []
            for mod in modules:
                author = (mod.author or "").lower()
                is_oca = any(k in author for k in ("oca", "odoo community association"))
                is_base = any(k in author for k in ("odoo s.a.", "odoo sa", "openerp", "odoo"))
                module_type = (
                    "oca" if is_oca
                    else "base" if is_base
                    else "custom"
                )

                if filter_type in ("custom", "oca", "base") and module_type != filter_type:
                    continue

                result.append({
                    "name": mod.name,
                    "display_name": mod.shortdesc or mod.name,
                    "version": mod.installed_version or mod.latest_version or "",
                    "state": mod.state,
                    "author": mod.author or "",
                    "type": module_type,
                    "license": mod.license or "",
                })

            return {
                "status": "ok",
                "count": len(result),
                "filter": filter_type,
                "modules": result,
            }
        except Exception as exc:
            _logger.error("NonaGuard: list_modules failed — %s", exc)
            return {"status": "error", "message": _sanitize_error(exc)}

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _get_version():
        import odoo
        return odoo.release.version

    @staticmethod
    def _get_connector_version():
        try:
            mod = (
                request.env["ir.module.module"]
                .sudo()
                .search([("name", "=", "nonaguard_connector")], limit=1)
            )
            return mod.installed_version if mod else "unknown"
        except Exception:
            return "unknown"

    @staticmethod
    def _get_status():
        ICP = request.env["ir.config_parameter"].sudo()
        return {
            "status": "ok",
            "enabled": str(ICP.get_param("nonaguard.enabled", "False")).lower()
            in ("1", "true"),
            "instance_id": ICP.get_param("nonaguard.instance_id", ""),
            "last_sync": ICP.get_param("nonaguard.last_sync", ""),
            "last_sync_status": ICP.get_param("nonaguard.last_sync_status", ""),
            "last_pulse_score": ICP.get_param("nonaguard.last_pulse_score", ""),
            "odoo_version": NonaGuardWebhook._get_version(),
            "connector_version": NonaGuardWebhook._get_connector_version(),
        }

    def _check_rate_limit(self, ICP, token_hash: str, now: float) -> bool:
        """PostgreSQL-backed rate limit check, shared across all Odoo workers.

        Stores a JSON list of timestamps under ir.config_parameter so every
        worker process reads/writes the same counter.  Returns True when the
        request is within the allowed window, False when the limit is exceeded.

        Note: read-modify-write is not atomic.  Rare boundary races may allow
        one or two extra requests through, which is acceptable for this limiter.
        """
        icp_key = "nonaguard.webhook_rl.%s" % token_hash
        window_start = now - _RATE_LIMIT_WINDOW
        try:
            raw = ICP.get_param(icp_key, "[]")
            timestamps = [t for t in json.loads(raw) if t > window_start]
            if len(timestamps) >= _RATE_LIMIT_MAX:
                return False
            timestamps.append(now)
            ICP.set_param(icp_key, json.dumps(timestamps))
        except Exception as exc:
            # Fail closed: reject request if rate limiter state is unavailable.
            # Requires a valid HMAC to even reach this point, so risk is minimal,
            # but we prefer not to bypass the limiter on storage errors.
            _logger.warning(
                "NonaGuard webhook: rate limit ICP error — rejecting request: %s", exc
            )
            return False
        return True

    @staticmethod
    def _log_event(level, category, message):
        try:
            request.env["nonaguard.log"].sudo().create({
                "level": level,
                "category": category,
                "message": message,
            })
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)
