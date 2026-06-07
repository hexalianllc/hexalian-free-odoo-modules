# -*- coding: utf-8 -*-
# Part of NonaGuard. See LICENSE file for full copyright and licensing details.

"""
NonaGuard Data Collector — Enterprise Edition

Collects module inventory, permission audits, system health data, custom module
analysis, performance metrics, and security diagnostics.  Pushes everything to
the NonaGuard SaaS (nonaguard.com) via authenticated REST API.

Key features:
- Structured JSON logging for all operations
- Automatic retry with exponential back-off
- Custom / third-party module detection & classification
- Performance metrics (cron health, DB stats)
- Security risk heuristics (over-privileged groups, public access)
- Deprecation & compatibility warnings
"""

import base64
import hashlib
import json
import logging
import os
import time
import traceback
from datetime import datetime, timedelta
from urllib.parse import parse_qs, urlparse

import requests

from odoo import api, fields, models
from odoo.tools import config

_logger = logging.getLogger(__name__)

NONAGUARD_API_DEFAULT = "https://api.nonaguard.com/api/v1"
NONAGUARD_API = NONAGUARD_API_DEFAULT

# Token encryption markers.
# ng1: = legacy XOR obfuscation (auto-migrated on first access)
# ng2: = Fernet AES-128-CBC + HMAC-SHA256 (current)
_TOKEN_MARKER_V1 = "ng1:"  # legacy XOR obfuscation
_TOKEN_MARKER_V2 = "ng2:"  # Fernet AES encryption
_TOKEN_MARKER = _TOKEN_MARKER_V2  # default for new tokens

# Fernet availability flag — graceful fallback to XOR if cryptography
# package is not installed (e.g. minimal Odoo setups).
try:
    from cryptography.fernet import Fernet as _Fernet, InvalidToken as _InvalidToken
    _HAS_FERNET = True
except ImportError:
    _Fernet = None
    _InvalidToken = Exception
    _HAS_FERNET = False

# Maximum retries for API calls
MAX_RETRIES = 3
RETRY_BACKOFF = 2  # base seconds for exponential backoff
RETRY_MAX_WAIT = 60  # cap retry wait at 60 seconds

# Well-known OCA / Odoo SA authors
_KNOWN_VENDORS = {
    "odoo s.a.", "odoo sa", "odoo", "openerp",
    "odoo community association (oca)",
    "oca", "tecnativa", "akretion",
}

_SAFE_CONFIG_KEYS = frozenset(
    {
        "workers",
        "max_cron_threads",
        "limit_memory_hard",
        "limit_memory_soft",
        "limit_time_cpu",
        "limit_time_real",
        "limit_time_real_cron",
        "limit_request",
        "db_maxconn",
        "proxy_mode",
        "list_db",
        "log_level",
        "server_wide_modules",
        "data_dir",
        "db_host",
        "db_port",
        "xmlrpc_port",
        "longpolling_port",
        "gevent_port",
    }
)

_SENSITIVE_KEY_FRAGMENTS = (
    "passwd",
    "password",
    "secret",
    "token",
    "key",
    "credential",
)


class NonaGuardCollector(models.AbstractModel):
    """Central data collector and API communicator for NonaGuard."""

    _name = "nonaguard.collector"
    _description = "NonaGuard Data Collector"

    # ------------------------------------------------------------------
    # Token obfuscation helpers (defense-in-depth for DB dumps)
    # ------------------------------------------------------------------

    @api.model
    def _derive_obfuscation_key(self):
        """Derive a per-database obfuscation key (legacy XOR compat)."""
        import hmac as _hmac
        db_name = self.env.cr.dbname or "odoo"
        return _hmac.new(
            b"nonaguard-token-obfuscation-v1",
            db_name.encode("utf-8"),
            hashlib.sha256,
        ).digest()

    @api.model
    def _derive_fernet_key(self):
        """Derive a Fernet-compatible key from the database name.

        Uses PBKDF2-HMAC-SHA256 with 100 000 iterations so the key is
        computationally expensive to brute-force even if the DB name is
        known.  Returns a URL-safe base64-encoded 32-byte key.
        """
        db_name = (self.env.cr.dbname or "odoo").encode("utf-8")
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            db_name,
            b"nonaguard-token-encryption-v2",
            100_000,
            dklen=32,
        )
        return base64.urlsafe_b64encode(dk)

    # -- legacy XOR helpers (kept for migration) --

    @api.model
    def _xor_obfuscate(self, plaintext):
        key = self._derive_obfuscation_key()
        token_bytes = plaintext.encode("utf-8")
        obfuscated = bytes(b ^ key[i % len(key)] for i, b in enumerate(token_bytes))
        return _TOKEN_MARKER_V1 + base64.b64encode(obfuscated).decode("ascii")

    @api.model
    def _xor_deobfuscate(self, stored):
        encoded = stored[len(_TOKEN_MARKER_V1):]
        key = self._derive_obfuscation_key()
        obfuscated = base64.b64decode(encoded)
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(obfuscated)).decode("utf-8")

    # -- Fernet AES helpers --

    @api.model
    def _obfuscate_token(self, plaintext):
        """Encrypt a token for storage.  Returns ``ng2:<fernet>``.

        Falls back to XOR if the ``cryptography`` package is unavailable.
        """
        if _HAS_FERNET:
            f = _Fernet(self._derive_fernet_key())
            encrypted = f.encrypt(plaintext.encode("utf-8"))
            return _TOKEN_MARKER_V2 + encrypted.decode("ascii")
        # Fallback: legacy XOR
        return self._xor_obfuscate(plaintext)

    @api.model
    def _deobfuscate_token(self, stored):
        """Decrypt a stored token.  Handles plain, ng1: (XOR) and ng2: (AES)."""
        if not stored:
            return stored

        # ng2: Fernet AES (current)
        if stored.startswith(_TOKEN_MARKER_V2):
            if not _HAS_FERNET:
                raise RuntimeError(
                    "Token encrypted with Fernet but 'cryptography' package "
                    "is not installed. Run: pip install cryptography"
                )
            f = _Fernet(self._derive_fernet_key())
            encrypted = stored[len(_TOKEN_MARKER_V2):].encode("ascii")
            return f.decrypt(encrypted).decode("utf-8")

        # ng1: legacy XOR — decrypt and auto-migrate to ng2:
        if stored.startswith(_TOKEN_MARKER_V1):
            plaintext = self._xor_deobfuscate(stored)
            # Auto-migrate to Fernet on first access
            try:
                self.env["ir.config_parameter"].sudo().set_param(
                    "nonaguard.api_token",
                    self._obfuscate_token(plaintext),
                )
                _logger.info("NonaGuard: migrated token encryption ng1→ng2")
            except Exception as _e:
                _logger.warning('NonaGuard: token migration ng1→ng2 failed: %s', _e)
            return plaintext

        # Plain text (legacy — still works)
        return stored

    @api.model
    def _get_token(self):
        """Retrieve and deobfuscate the API token."""
        stored = self.env["ir.config_parameter"].sudo().get_param("nonaguard.api_token")
        return self._normalize_connector_token(self._deobfuscate_token(stored))

    @api.model
    def _set_token(self, plaintext):
        """Obfuscate and store the API token."""
        plaintext = self._normalize_connector_token(plaintext)
        if not plaintext:
            self.env["ir.config_parameter"].sudo().set_param("nonaguard.api_token", "")
            return
        self.env["ir.config_parameter"].sudo().set_param(
            "nonaguard.api_token",
            self._obfuscate_token(plaintext),
        )

    @api.model
    def _normalize_connector_token(self, token):
        """Normalize token input from Settings/UI pastes.

        Accepts full token, accidental 'Bearer <token>', or connect URL with
        query parameter t=<token>. Strips quotes/whitespace.
        """
        value = (token or "").strip().strip('"').strip("'")
        if value.lower().startswith("bearer "):
            parts = value.split(None, 1)
            value = parts[1].strip() if len(parts) > 1 else ""
        if value.startswith("http://") or value.startswith("https://"):
            try:
                parsed = urlparse(value)
                url_token = (parse_qs(parsed.query).get("t") or [""])[0]
                if url_token:
                    value = url_token
            except Exception:
                pass
        value = "".join(str(value or "").split())
        return value.strip().strip('"').strip("'")

    @api.model
    def _get_api_url(self):
        """Return the NonaGuard API base URL.

        Reads ``nonaguard.api_url`` from system parameters, falling back
        to the built-in default.  Strips any trailing slash.
        """
        url = (
            self.env["ir.config_parameter"]
            .sudo()
            .get_param("nonaguard.api_url", NONAGUARD_API_DEFAULT)
        )
        return (url or NONAGUARD_API_DEFAULT).rstrip("/")

    @api.model
    def _troubleshoot_hint(self, error):
        """Return a human-readable troubleshooting hint for common errors."""
        err = str(error).lower()
        if "does not exist" in err and "database" in err:
            return (
                "Hint: The database name in your connector token is incorrect "
                "or the database has not been initialised yet. Verify the "
                "'Database' field in Settings \u2192 NonaGuard matches the "
                "name shown in Odoo's URL or the --db-filter in odoo.conf."
            )
        if "role" in err and "does not exist" in err:
            return (
                "Hint: The PostgreSQL user configured for this Odoo instance "
                "does not exist. Check your database credentials and that the "
                "database was initialised with the correct user."
            )
        if "socket" in err and ("not found" in err or "no such file" in err):
            return (
                "Hint: Cannot reach the PostgreSQL socket. The database server "
                "may not be running, or the socket path in the Odoo "
                "configuration is wrong."
            )
        if "connection" in err and ("refused" in err or "reset" in err):
            return (
                "Hint: The server actively refused the connection. "
                "Check that your firewall allows outbound HTTPS (port 443) "
                "to api.nonaguard.com."
            )
        if "name or service not known" in err or "nodename nor servname" in err:
            return (
                "Hint: DNS resolution failed. Verify that your server "
                "can resolve api.nonaguard.com (try: host api.nonaguard.com)."
            )
        if "timeout" in err or "timed out" in err:
            return (
                "Hint: The request timed out. This usually indicates a "
                "proxy, firewall, or network issue. Check your outbound "
                "HTTPS connectivity and any proxy configuration in odoo.conf."
            )
        if "ssl" in err or "certificate" in err:
            return (
                "Hint: SSL/TLS error. Ensure your server's CA certificates "
                "are up to date (e.g. apt install ca-certificates). If behind "
                "a corporate proxy, add its CA to the trusted store."
            )
        if "403" in err or "forbidden" in err:
            return (
                "Hint: Access forbidden. Try regenerating your API token at "
                "nonaguard.com/dashboard/settings, or clear the Instance ID in System "
                "Parameters and re-sync."
            )
        return ""

    @api.model
    def validate_configuration(self):
        """Validate current NonaGuard configuration before saving.

        Returns a list of issues (empty = all good). Each issue is a dict
        with ``field``, ``level`` ('error'|'warning'), and ``message``.
        """
        ICP = self.env["ir.config_parameter"].sudo()
        issues = []

        # 1. Token format check
        token = ICP.get_param("nonaguard.api_token", "")
        if token and not token.startswith(("ng1:", "ng2:")):
            # Plain text token — check minimal format
            stripped = token.strip()
            if len(stripped) < 20:
                issues.append({
                    "field": "nonaguard_api_token",
                    "level": "warning",
                    "message": (
                        "API token looks too short (%d chars). "
                        "Copy the full token from nonaguard.com/dashboard/settings."
                        % len(stripped)
                    ),
                })
            if " " in stripped or "\n" in stripped:
                issues.append({
                    "field": "nonaguard_api_token",
                    "level": "error",
                    "message": (
                        "API token contains whitespace. "
                        "Make sure you copied only the token, with no "
                        "extra spaces or line breaks."
                    ),
                })

        # 2. API URL format check
        api_url = ICP.get_param("nonaguard.api_url", "")
        if api_url:
            if not api_url.startswith("https://"):
                issues.append({
                    "field": "nonaguard_api_url",
                    "level": "error",
                    "message": (
                        "API URL must start with https://. "
                        "HTTP is not supported for security reasons."
                    ),
                })
            if api_url.endswith("/"):
                issues.append({
                    "field": "nonaguard_api_url",
                    "level": "warning",
                    "message": (
                        "API URL has a trailing slash — it will be "
                        "stripped automatically, but you can remove it."
                    ),
                })

        # 3. Enabled but no token
        enabled = ICP.get_param("nonaguard.enabled", "False")
        if enabled and enabled.lower() in ("true", "1") and not token:
            issues.append({
                "field": "nonaguard_api_token",
                "level": "error",
                "message": (
                    "Sync is enabled but no API token is configured. "
                    "Paste your token from nonaguard.com/dashboard/settings."
                ),
            })

        return issues

    # ------------------------------------------------------------------
    # Public API (called by cron / UI / webhook)
    # ------------------------------------------------------------------

    @api.model
    def collect_and_push(self, scan_id=None):
        """Collect system data and push to NonaGuard API.

        Gathers module inventory, permission audits, system metadata,
        custom module analysis, performance metrics, and security
        diagnostics.  Handles retries and comprehensive error logging.

        Args:
            scan_id: Optional scan ID from the SaaS dashboard.  When
                provided, the payload includes it so the backend can link
                the push to the correct pending scan document.

        Returns:
            Tuple of ``(success: bool, data: dict | None, error: str | None)``.
        """
        ICP = self.env["ir.config_parameter"].sudo()
        start_time = time.time()

        if not self._is_enabled():
            _logger.info("NonaGuard: sync disabled — skipping")
            self._log_activity("info", "sync", "Sync skipped (disabled)")
            return False, None, "Connector is disabled"

        # On-demand-only mode: scheduled full-sync cron must never execute.
        # Valid entry points are:
        #   - manual Settings button (nonaguard_manual_trigger=True)
        #   - SaaS queued action via heartbeat (scan_id provided)
        if not self.env.context.get("nonaguard_manual_trigger") and not scan_id:
            _logger.info("NonaGuard: scheduled full-sync blocked (on-demand mode)")
            self._log_activity("info", "sync", "Scheduled full-sync blocked (on-demand mode)")
            return False, None, "Scheduled sync disabled (on-demand mode)"

        # ── Distributed sync lock (prevent concurrent cron execution) ─────────
        # Use PostgreSQL advisory lock for atomicity (no race conditions).
        # Lock ID derived from a fixed constant to avoid collisions.
        _ADVISORY_LOCK_ID = 7483920  # arbitrary unique ID for NonaGuard sync
        _LOCK_PARAM = "nonaguard.sync_lock_ts"
        _LOCK_TIMEOUT_SECONDS = 7200  # 2 hours — max expected scan duration

        # Try to acquire non-blocking advisory lock
        cr = self.env.cr
        cr.execute("SELECT pg_try_advisory_lock(%s)", (_ADVISORY_LOCK_ID,))
        lock_acquired = cr.fetchone()[0]
        if not lock_acquired:
            if scan_id:
                ICP.set_param("nonaguard.pending_scan_id", scan_id)
                _msg = (
                    "Sync already running — scan_id '%s' queued for post-sync push." % scan_id
                )
            else:
                _msg = "Sync already in progress (advisory lock held). Skipping."
            _logger.info("NonaGuard: %s", _msg)
            self._log_activity("info", "sync", _msg)
            return False, None, "Sync already in progress"

        # Also check the timestamp-based fallback (stale lock protection)
        existing_lock = ICP.get_param(_LOCK_PARAM, "")
        if existing_lock:
            try:
                lock_dt = fields.Datetime.from_string(existing_lock)
                if lock_dt and (fields.Datetime.now() - lock_dt).total_seconds() < _LOCK_TIMEOUT_SECONDS:
                    if scan_id:
                        ICP.set_param("nonaguard.pending_scan_id", scan_id)
                        _msg = (
                            "Sync already running (timestamp lock) — scan_id '%s' queued for post-sync push." % scan_id
                        )
                    else:
                        _msg = (
                            "Sync already in progress (started %s). "
                            "Skipping to prevent duplicate data." % existing_lock
                        )
                    _logger.info("NonaGuard: %s", _msg)
                    self._log_activity("info", "sync", _msg)
                    cr.execute("SELECT pg_advisory_unlock(%s)", (_ADVISORY_LOCK_ID,))
                    return False, None, "Sync already in progress"
            except Exception as _lock_err:
                _logger.debug("NonaGuard: lock parse error — %s", _lock_err)
        ICP.set_param(_LOCK_PARAM, fields.Datetime.now())
        # ─────────────────────────────────────────────────────────────────────

        # Init collection-error tracking (populated by _safe_collect via context)
        _collection_errors = []
        self = self.with_context(_ng_collection_errors=_collection_errors)

        token = self._get_token()
        instance_id = ICP.get_param("nonaguard.instance_id")

        if not token:
            msg = (
                "NonaGuard: no API token configured. "
                "Go to Settings → NonaGuard to paste your token from "
                "nonaguard.com/dashboard/settings"
            )
            _logger.warning(msg)
            self._log_activity("warning", "sync", msg)
            # Release lock so the next sync attempt is not blocked
            ICP.set_param("nonaguard.sync_lock_ts", "")
            try:
                cr.execute("SELECT pg_advisory_unlock(%s)", (_ADVISORY_LOCK_ID,))
            except Exception:
                pass
            return False, None, "No API token configured"

        # Collect all data — log progress at each phase
        self._log_activity("info", "sync", "[1/4] Collecting module inventory & system info...")
        try:
            modules = self._collect_modules()
            permissions = self._collect_permissions()
            system_info = self._collect_system_info()
            self._log_activity("info", "sync", f"[2/4] Core data collected ({len(modules)} modules). Analyzing custom code & risks...")
            custom_analysis = self._analyse_custom_modules(modules)
            performance = self._collect_performance_metrics()
            security_risks = self._collect_security_risks()
            deprecation_warnings = self._collect_deprecation_warnings(modules)
        except Exception as _core_collect_err:
            # Release lock so subsequent syncs are not permanently blocked
            ICP.set_param("nonaguard.sync_lock_ts", "")
            try:
                cr.execute("SELECT pg_advisory_unlock(%s)", (_ADVISORY_LOCK_ID,))
            except Exception:
                pass
            raise
        self._log_activity("info", "sync", "[3/4] Running compliance, readiness & deep checks...")

        # ── New v4 collectors (each wrapped for backward compat) ──
        compliance_checklist = self._safe_collect(self._collect_compliance_checklist)
        upgrade_readiness = self._safe_collect(self._assess_upgrade_readiness, modules)
        email_health = self._safe_collect(self._collect_email_health)
        backup_status = self._safe_collect(self._collect_backup_status)
        config_audit = self._safe_collect(self._collect_config_audit)
        user_security_audit = self._safe_collect(self._collect_user_security_audit)
        storage_metrics = self._safe_collect(self._collect_storage_metrics)
        cron_health_detail = self._safe_collect(self._collect_cron_health_detail)
        # ── v5 collectors ────────────────────────────────────────────────
        error_logs = self._safe_collect(self._collect_error_logs)
        log_summary = self._safe_collect(self._collect_log_summary)
        postgres_health = self._collect_cached("postgres_health", 3600, self._collect_postgres_health, force=bool(scan_id))
        # ── v6 deep collectors (source analysis, pip, system deep) ───
        source_analysis = self._collect_cached(
            "source_analysis",
            21600,
            lambda: self._collect_source_analysis_with_timeout(timeout_seconds=30),
            force=bool(scan_id),
        )
        pip_dependencies = self._safe_collect(self._collect_pip_dependencies)
        system_info_deep = self._safe_collect(self._collect_system_info_deep)
        # ── v7 security collectors ─────────────────────────────────────────────
        ssl_certificate = self._safe_collect(self._collect_ssl_certificate)
        auth_attempts = self._safe_collect(self._collect_auth_attempts)
        password_policy = self._safe_collect(self._collect_password_policy)
        recent_permission_changes = self._safe_collect(self._collect_recent_permission_changes)
        external_integrations = self._safe_collect(self._collect_external_integrations)
        dormant_privileged_accounts = self._safe_collect(self._collect_dormant_privileged_accounts)
        session_config = self._safe_collect(self._collect_session_config)
        security_headers = self._collect_cached("security_headers", 3600, self._collect_security_headers, force=bool(scan_id))
        record_rules = self._safe_collect(self._collect_record_rules)
        group_permissions = self._safe_collect(self._collect_group_permissions)
        public_routes = self._safe_collect(self._collect_public_routes)
        mail_aliases = self._safe_collect(self._collect_mail_aliases)
        attachment_config = self._safe_collect(self._collect_attachment_config)
        # ── v8 data quality collector ─────────────────────────────────────────
        data_quality = self._safe_collect(self._collect_data_quality)
        # ── v9 agency collectors ──────────────────────────────────────────────
        custom_fields_audit = self._safe_collect(self._collect_custom_fields)
        view_customizations = self._safe_collect(self._collect_view_customizations)
        integration_audit = self._safe_collect(self._collect_integration_audit)
        multicompany_audit = self._safe_collect(self._collect_multicompany_audit)
        # ── v10 business health collector ─────────────────────────────────────
        business_health = self._safe_collect(self._collect_business_health)
        # ── v11 accounting health checks ─────────────────────────────────────
        accounting_health = self._safe_collect(self._collect_accounting_health)
        self._log_activity("info", "sync", "[4/4] All data collected. Pushing payload to NonaGuard SaaS...")

        # ── Pre-payload list truncation (prevent oversized payloads) ─────────
        # For each list that could grow unbounded, cap it before transmitting.
        # The `_truncated_fields` key tells the backend which fields were clipped.
        _MAX_MODULES_SEND = 5000
        _MAX_PERMISSIONS_SEND = 2000
        _MAX_CRON_DETAIL_SEND = 200
        _MAX_PIP_SEND = 500
        _MAX_PERM_CHANGES_SEND = 100
        _MAX_DORMANT_SEND = 100
        _MAX_EXT_INT_SEND = 100
        _MAX_COMPLIANCE_SEND = 100
        _MAX_CONFIG_AUDIT_SEND = 100
        _MAX_RECORD_RULES_SEND = 500
        _MAX_GROUP_PERM_SEND = 200
        _MAX_PUBLIC_ROUTES_SEND = 300
        _MAX_MAIL_ALIASES_SEND = 100
        _MAX_CUSTOM_FIELDS_SEND = 300
        _MAX_VIEW_CUSTOMIZATIONS_SEND = 200

        _truncated_fields = []

        def _cap(lst, limit, name):
            if not isinstance(lst, list):
                return lst
            if len(lst) > limit:
                _truncated_fields.append("%s:%d/%d" % (name, limit, len(lst)))
                return lst[:limit]
            return lst

        modules = _cap(modules, _MAX_MODULES_SEND, "modules")
        permissions = _cap(permissions, _MAX_PERMISSIONS_SEND, "permissions")
        cron_health_detail = _cap(cron_health_detail or [], _MAX_CRON_DETAIL_SEND, "cron_health_detail")
        pip_dependencies = _cap(pip_dependencies or [], _MAX_PIP_SEND, "pip_dependencies")
        recent_permission_changes = _cap(recent_permission_changes or [], _MAX_PERM_CHANGES_SEND, "recent_permission_changes")
        dormant_privileged_accounts = _cap(dormant_privileged_accounts or [], _MAX_DORMANT_SEND, "dormant_privileged_accounts")
        external_integrations = _cap(external_integrations or [], _MAX_EXT_INT_SEND, "external_integrations")
        compliance_checklist = _cap(compliance_checklist or [], _MAX_COMPLIANCE_SEND, "compliance_checklist")
        config_audit = _cap(config_audit or [], _MAX_CONFIG_AUDIT_SEND, "config_audit")
        record_rules = _cap(record_rules or [], _MAX_RECORD_RULES_SEND, "record_rules")
        group_permissions = _cap(group_permissions or [], _MAX_GROUP_PERM_SEND, "group_permissions")
        public_routes = _cap(public_routes or [], _MAX_PUBLIC_ROUTES_SEND, "public_routes")
        mail_aliases = _cap(mail_aliases or [], _MAX_MAIL_ALIASES_SEND, "mail_aliases")
        # v9 agency caps
        _cf_high_risk = (custom_fields_audit or {}).get("high_risk", [])
        if isinstance(_cf_high_risk, list) and len(_cf_high_risk) > _MAX_CUSTOM_FIELDS_SEND:
            custom_fields_audit["high_risk"] = _cf_high_risk[:_MAX_CUSTOM_FIELDS_SEND]
            _truncated_fields.append("custom_fields_high_risk:%d/%d" % (_MAX_CUSTOM_FIELDS_SEND, len(_cf_high_risk)))
        _vc_risks = (view_customizations or {}).get("security_risks", [])
        if isinstance(_vc_risks, list) and len(_vc_risks) > _MAX_VIEW_CUSTOMIZATIONS_SEND:
            view_customizations["security_risks"] = _vc_risks[:_MAX_VIEW_CUSTOMIZATIONS_SEND]
            _truncated_fields.append("view_customizations_risks:%d/%d" % (_MAX_VIEW_CUSTOMIZATIONS_SEND, len(_vc_risks)))
        if isinstance(source_analysis, dict) and source_analysis.get("summary", {}).get("timed_out"):
            _truncated_fields.append("source_analysis:timeout")
        # ─────────────────────────────────────────────────────────────────────

        payload = {
            "instance_id": instance_id or None,
            "odoo_version": self._get_odoo_version(),
            "connector_version": self._get_connector_version(),
            "modules": modules,
            "permissions": permissions,
            "system_info": system_info,
            "custom_module_analysis": custom_analysis,
            "performance_metrics": performance,
            "security_risks": security_risks,
            "deprecation_warnings": deprecation_warnings,
            # New v4 fields
            "compliance_checklist": compliance_checklist or [],
            "upgrade_readiness": upgrade_readiness or {},
            "email_health": email_health or {},
            "backup_status": backup_status or {},
            "config_audit": config_audit or [],
            "user_security_audit": user_security_audit or {},
            "storage_metrics": storage_metrics or {},
            "cron_health_detail": cron_health_detail or [],
            # v5 fields
            "error_logs": error_logs or {},
            "postgres_health": postgres_health or {},
            "log_summary": log_summary or {},
            # v6 deep fields
            "source_analysis": source_analysis or {},
            "pip_dependencies": pip_dependencies or [],
            "system_info_deep": system_info_deep or {},
            # v7 security fields
            "ssl_certificate": ssl_certificate or {},
            "auth_attempts": auth_attempts or {},
            "password_policy": password_policy or {},
            "recent_permission_changes": recent_permission_changes or [],
            "external_integrations": external_integrations or [],
            "dormant_privileged_accounts": dormant_privileged_accounts or [],
            "session_config": session_config or {},
            "security_headers": security_headers or {},
            "record_rules": record_rules or [],
            "group_permissions": group_permissions or [],
            "public_routes": public_routes or [],
            "mail_aliases": mail_aliases or [],
            "attachment_config": attachment_config or {},
            # v8 data quality
            "data_quality": data_quality or {},
            # v9 agency collectors
            "custom_fields_audit": custom_fields_audit or {},
            "view_customizations": view_customizations or {},
            "integration_audit": integration_audit or {},
            "multicompany_audit": multicompany_audit or {},
            # v9 environment context (mirrors system_info for backend convenience)
            "environment_context": system_info.get("environment", "production"),
            "internet_facing": system_info.get("internet_facing", True),
            "collected_at": fields.Datetime.now().isoformat(),
            # v10 business health (accounting / data anomaly detectors)
            "business_health": business_health or {},
            # v11 accounting health checks (Agency+ gating enforced on SaaS)
            "accounting_health": accounting_health or {},
            # Collection quality: list of collectors that failed during this sync.
            # Empty = all data collected successfully.
            # Non-empty = some metrics may be missing; score may be partial.
            "_collection_errors": _collection_errors or [],
            # Payload size control: which fields were clipped before sending.
            "_truncated_fields": _truncated_fields,
        }

        # Include scan_id so the SaaS backend can link this push to
        # the correct pending scan document (dashboard-triggered).
        if scan_id:
            payload["scan_id"] = scan_id

        # Sanitize payload types before sending
        payload = self._sanitize_payload(payload)

        # Debug logging of outgoing payload (development mode)
        if _logger.isEnabledFor(logging.DEBUG):
            payload_size = len(json.dumps(payload, default=str))
            _logger.debug(
                "NonaGuard: payload summary — size=%dB, modules=%d, "
                "permissions=%d, risks=%d, deprecations=%d",
                payload_size, len(payload.get("modules", [])),
                len(payload.get("permissions", [])),
                len(payload.get("security_risks", [])),
                len(payload.get("deprecation_warnings", [])),
            )

        # Push with retry
        success, data, error_msg = self._push_with_retry(token, payload)

        duration = round(time.time() - start_time, 2)

        if success:
            # Save instance_id if first sync
            if data.get("instance_id") and not instance_id:
                ICP.set_param("nonaguard.instance_id", data["instance_id"])

            ICP.set_param("nonaguard.last_sync", fields.Datetime.now())
            ICP.set_param("nonaguard.last_sync_status", "success")

            # Process next_actions returned by SaaS (execute without waiting for heartbeat)
            next_actions = data.get("next_actions") or []
            for action_item in next_actions[:3]:  # max 3 queued actions per push
                action = action_item.get("action") if isinstance(action_item, dict) else action_item
                action_id = action_item.get("id", "") if isinstance(action_item, dict) else ""
                if action:
                    try:
                        self._execute_pending_action(action, action_id, {})
                    except Exception as _ae:
                        _logger.warning("NonaGuard: next_action %s failed: %s", action, _ae)
            ICP.set_param(
                "nonaguard.last_pulse_score",
                str(data.get("pulse_score", 0)),
            )
            ICP.set_param("nonaguard.last_grade", data.get("grade", ""))

            # Reset consecutive failure counter on success
            ICP.set_param("nonaguard.consecutive_failures", "0")
            # Release sync lock on success
            ICP.set_param("nonaguard.sync_lock_ts", "")
            try:
                self.env.cr.execute("SELECT pg_advisory_unlock(%s)", (7483920,))
            except Exception:
                pass

            # ── Post-sync push for parked scan_id (cron collision recovery) ──
            pending_scan_id = ICP.get_param("nonaguard.pending_scan_id", "")
            if pending_scan_id and pending_scan_id != scan_id:
                try:
                    ICP.set_param("nonaguard.pending_scan_id", "")
                    # Re-use the full payload already collected and sanitized —
                    # only swap the scan_id so the SaaS backend can link it to
                    # the correct dashboard-triggered scan document.  Sending a
                    # bare mini-payload fails validation: odoo_version,
                    # connector_version, modules and system_info.db_name are
                    # all required by /push.
                    _psp_payload = dict(payload)
                    _psp_payload["scan_id"] = pending_scan_id
                    _psp_payload["collected_at"] = fields.Datetime.now().isoformat()
                    _ok_psp, _, _err_psp = self._push_with_retry(token, _psp_payload)
                    if _ok_psp:
                        _logger.info(
                            "NonaGuard: post-sync push sent for parked scan_id '%s'",
                            pending_scan_id,
                        )
                        self._log_activity(
                            "info", "sync",
                            "Post-sync push sent for parked scan_id '%s'" % pending_scan_id,
                        )
                    else:
                        _logger.warning(
                            "NonaGuard: post-sync push for scan_id '%s' rejected by SaaS: %s",
                            pending_scan_id, _err_psp,
                        )
                except Exception as _psp_err:
                    _logger.warning(
                        "NonaGuard: post-sync push for scan_id '%s' failed: %s",
                        pending_scan_id, _psp_err,
                    )
            # ──────────────────────────────────────────────────────────────────

            warnings_count = (
                len(security_risks)
                + len(deprecation_warnings)
                + custom_analysis.get("warnings_count", 0)
            )
            recommendations = data.get("recommendations", [])

            self._record_scan(
                status="success",
                pulse_score=data.get("pulse_score"),
                modules_count=len(modules),
                users_count=system_info.get("active_users", 0),
                custom_modules_count=custom_analysis.get("custom_count", 0),
                warnings_count=warnings_count,
                duration=duration,
                summary=self._build_success_summary(
                    data, len(modules), warnings_count, recommendations,
                ),
            )

            self._log_activity(
                "info", "sync",
                f"Sync completed in {duration}s — "
                f"score={data.get('pulse_score', 'N/A')}, "
                f"modules={len(modules)}, warnings={warnings_count}",
            )
            _logger.info(
                "NonaGuard: sync completed in %.2fs (score=%s)",
                duration,
                data.get("pulse_score", "N/A"),
            )
            return True, data, None
        else:
            # Release sync lock on error path too — prevents permanent deadlock
            ICP.set_param("nonaguard.sync_lock_ts", "")
            try:
                self.env.cr.execute("SELECT pg_advisory_unlock(%s)", (7483920,))
            except Exception:
                pass
            ICP.set_param("nonaguard.last_sync_status", "error")
            ICP.set_param("nonaguard.last_sync_error", (error_msg or "unknown")[:200])

            # Track consecutive failures for circuit breaker
            failures = int(ICP.get_param("nonaguard.consecutive_failures", "0"))
            new_failures = failures + 1
            ICP.set_param("nonaguard.consecutive_failures", str(new_failures))

            # Update status detail for user visibility
            if new_failures >= 3:
                ICP.set_param(
                    "nonaguard.last_sync_status_detail",
                    "Circuit breaker active: %d consecutive failures. "
                    "Last error: %s. Click 'Sync Now' to retry manually."
                    % (new_failures, (error_msg or "unknown")[:100]),
                )

            self._record_scan(
                status="error",
                modules_count=len(modules),
                error_message=error_msg,
                duration=duration,
            )

            self._log_activity(
                "error", "sync",
                f"Sync failed after {duration}s — {error_msg}",
            )
            _logger.error("NonaGuard: sync failed — %s", error_msg)
            self._queue_failed_payload(payload, error_msg)
            return False, None, error_msg

    @api.model
    def _collect_heartbeat_metrics(self):
        """Collect cheap mini-analysis metrics for the enriched heartbeat.

        All queries are designed to complete in < 0.5s total.  Any failure is
        silently swallowed so it never breaks the heartbeat.
        """
        metrics = {}
        cutoff_1h = fields.Datetime.now() - timedelta(hours=1)

        # ── Memory (RSS) via psutil if available ─────────────────────────
        try:
            import psutil
            import os as _os
            proc = psutil.Process(_os.getpid())
            mem = proc.memory_info()
            metrics["memory_rss_mb"] = round(mem.rss / 1024 / 1024, 1)
            metrics["memory_vms_mb"] = round(mem.vms / 1024 / 1024, 1)
        except Exception:
            pass

        # ── Disk usage ────────────────────────────────────────────────────
        try:
            import shutil
            total, used, free = shutil.disk_usage("/")
            if total > 0:
                metrics["disk_usage_pct"] = round(used / total * 100, 1)
        except Exception:
            pass

        # ── Active workers (Odoo config) ──────────────────────────────────
        try:
            from odoo.tools import config as odoo_config
            workers = int(odoo_config.get("workers", 0) or 0)
            metrics["active_workers"] = workers
        except Exception:
            pass

        # ── Cron failures in last hour ────────────────────────────────────
        try:
            cron_failures = (
                self.env["ir.logging"]
                .sudo()
                .search_count([
                    ("level", "in", ["ERROR", "CRITICAL"]),
                    ("create_date", ">=", cutoff_1h),
                    ("name", "ilike", "odoo.addons.base.models.ir_cron"),
                ])
            )
            metrics["cron_failures_1h"] = cron_failures
        except Exception:
            pass

        # ── Error log count in last hour ──────────────────────────────────
        try:
            error_count = (
                self.env["ir.logging"]
                .sudo()
                .search_count([
                    ("level", "in", ["ERROR", "CRITICAL"]),
                    ("create_date", ">=", cutoff_1h),
                ])
            )
            metrics["error_logs_1h"] = error_count
        except Exception:
            pass

        # ── Failed mail count in last hour ────────────────────────────────
        try:
            failed_mails = (
                self.env["mail.mail"]
                .sudo()
                .search_count([
                    ("state", "=", "exception"),
                    ("write_date", ">=", cutoff_1h),
                ])
            )
            metrics["failed_mails_1h"] = failed_mails
        except Exception:
            pass

        # ── Active user session count ─────────────────────────────────────
        try:
            metrics["session_count"] = (
                self.env["res.users"]
                .sudo()
                .search_count([("active", "=", True), ("share", "=", False)])
            )
        except Exception:
            pass

        # ── OCA job_queue depth (if installed) ───────────────────────────
        try:
            if self.env["ir.module.module"].sudo().search_count(
                [("name", "=", "queue_job"), ("state", "=", "installed")]
            ):
                metrics["queue_depth"] = self.env["queue.job"].sudo().search_count(
                    [("state", "in", ["pending", "enqueued"])]
                )
        except Exception:
            pass

        return metrics

    def send_log_stream(self):
        """Stream recent ERROR/CRITICAL ir.logging entries to NonaGuard.

        Called every heartbeat cycle (or standalone by cron).  Sends only
        entries created since the last successful stream — deduplication is
        handled server-side via hash(message + timestamp).
        """
        ICP = self.env["ir.config_parameter"].sudo()

        if not self._is_enabled():
            self._log_activity(
                "info", "heartbeat",
                "Heartbeat skipped (connector disabled or sync circuit breaker active)",
            )
            return

        token = self._get_token()
        instance_id = ICP.get_param("nonaguard.instance_id")
        if not token:
            self._log_activity(
                "warning", "heartbeat",
                "Heartbeat skipped: no API token configured. Configure token in Settings > NonaGuard.",
            )
            return
        if not instance_id:
            self._log_activity(
                "warning", "heartbeat",
                "Heartbeat skipped: no instance_id yet. Run a manual sync to register this instance.",
            )
            return

        import re as _re
        _SENSITIVE = _re.compile(
            r"(password|passwd|secret|token|api_key|authorization"
            r"|bearer|smtp_pass|db_password|private_key"
            r"|access_token|refresh_token|client_secret"
            r"|credentials|session_id)\s*[:=]\s*\S+",
            _re.IGNORECASE,
        )
        _PATH_PAT = _re.compile(r"/(?:home|opt|var|etc|usr)/\S+")
        _EMAIL_PAT = _re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\b", _re.IGNORECASE)

        def _sanitize(msg):
            msg = _SENSITIVE.sub(r"\1=***", msg or "")
            msg = _PATH_PAT.sub("[path]", msg)
            msg = _EMAIL_PAT.sub("[email]", msg)
            return msg[:200]

        # Only fetch entries since last stream (default: last 5 minutes)
        last_stream_raw = ICP.get_param("nonaguard.last_log_stream")
        try:
            last_stream = fields.Datetime.from_string(last_stream_raw) if last_stream_raw else None
        except Exception:
            last_stream = None
        cutoff = last_stream if last_stream else (fields.Datetime.now() - timedelta(minutes=5))

        try:
            logs = (
                self.env["ir.logging"]
                .sudo()
                .search_read(
                    [
                        ("level", "in", ["ERROR", "CRITICAL"]),
                        ("create_date", ">=", cutoff),
                    ],
                    ["level", "name", "message", "func", "path", "line", "create_date"],
                    limit=50,
                    order="create_date asc",
                )
            )
            if not logs:
                ICP.set_param("nonaguard.last_log_stream", fields.Datetime.now())
                return

            entries = [
                {
                    "level": e.get("level", ""),
                    "logger": e.get("name", ""),
                    "message": _sanitize(e.get("message", "")),
                    "func_name": e.get("func", ""),
                    "path": _PATH_PAT.sub("[path]", e.get("path", "") or ""),
                    "line_no": e.get("line") or 0,
                    "ts": str(e.get("create_date", "")),
                    "msg_hash": hashlib.sha256(
                        (instance_id + str(e.get("create_date", ""))
                         + _sanitize(e.get("message", ""))[:200]).encode()
                    ).hexdigest(),
                }
                for e in logs
            ]

            resp = requests.post(
                f"{self._get_api_url()}/collector/log-stream",
                json={"instance_id": instance_id, "entries": entries},
                headers=self._api_headers(token),
                timeout=8,
                verify=True,
            )
            resp.raise_for_status()
            ICP.set_param("nonaguard.last_log_stream", fields.Datetime.now())
            _logger.debug("NonaGuard: log stream sent (%d entries)", len(entries))

        except Exception as exc:
            _logger.debug("NonaGuard: log stream failed — %s", exc)

    def send_heartbeat(self):
        """Send an enriched heartbeat ping to NonaGuard SaaS.

        Includes mini-analysis metrics (memory, cron failures, error counts,
        mail failures) collected cheaply from the local Odoo instance.
        The SaaS response may include a ``pending_action`` — a queued command
        submitted via the dashboard.  If present, execute it immediately so
        that the dashboard can trigger actions within a single heartbeat cycle.
        """
        ICP = self.env["ir.config_parameter"].sudo()

        if not self._is_enabled():
            return

        token = self._get_token()
        if not token:
            return
        instance_id = ICP.get_param("nonaguard.instance_id", "")
        # NOTE: instance_id may be empty for fresh installs that have never
        # completed a full sync. The heartbeat runs anyway so the SaaS can
        # deliver a `trigger_scan` action that will perform the first push
        # and register the instance_id automatically.

        # ── Circuit breaker: after 10 consecutive failures throttle to 1/hour ─
        try:
            _hb_failures = int(ICP.get_param("nonaguard.heartbeat_failures", "0"))
        except (ValueError, TypeError):
            _hb_failures = 0
            ICP.set_param("nonaguard.heartbeat_failures", "0")
        if _hb_failures >= 10:
            last_hb = ICP.get_param("nonaguard.last_heartbeat", "")
            if last_hb:
                try:
                    last_hb_dt = fields.Datetime.from_string(last_hb)
                    if last_hb_dt and (fields.Datetime.now() - last_hb_dt).total_seconds() < 3600:
                        _logger.debug(
                            "NonaGuard: heartbeat circuit breaker active "
                            "(%d failures) — throttled to 1/hour", _hb_failures
                        )
                        self._log_activity(
                            "warning", "heartbeat",
                            "Heartbeat circuit breaker active (%d consecutive failures); throttled to 1/hour." % _hb_failures,
                        )
                        return
                except Exception:
                    pass
        # ─────────────────────────────────────────────────────────────────────

        # Collect mini-analysis metrics (cheap, < 0.5s)
        metrics = self._collect_heartbeat_metrics()

        # Stream recent error logs alongside the heartbeat
        try:
            self.send_log_stream()
        except Exception as log_exc:
            _logger.debug("NonaGuard: log stream in heartbeat failed — %s", log_exc)

        # Build payload once — reused for logging on failure path
        _hb_payload = {
            "instance_id": instance_id,
            "odoo_version": self._get_odoo_version(),
            "connector_version": self._get_connector_version(),
            "active_users": self.env["res.users"].sudo().search_count(
                [("active", "=", True), ("share", "=", False)]
            ),
            "timestamp": fields.Datetime.now().isoformat(),
            **metrics,
        }

        # Retry one pending full payload first (offline queue recovery)
        try:
            self._retry_pending_payload(token)
        except Exception as pending_exc:
            _logger.debug("NonaGuard: pending payload retry failed — %s", pending_exc)

        try:
            resp = requests.post(
                f"{self._get_api_url()}/collector/heartbeat",
                json=_hb_payload,
                headers=self._api_headers(token),
                timeout=8,
                verify=True,
            )

            # Handle specific HTTP errors with actionable messages
            if resp.status_code == 403:
                detail = "access denied"
                try:
                    detail = resp.json().get("detail", detail)
                except Exception:
                    pass
                # ANTI_SPOOF 403 means our stored instance_id no longer matches
                # the token (e.g. instance was deleted and re-added). Auto-clear
                # nonaguard.instance_id so the next sync re-registers correctly.
                if "ANTI_SPOOF" in detail:
                    ICP.set_param("nonaguard.instance_id", "")
                    msg = (
                        "Heartbeat rejected (ANTI_SPOOF): instance ID mismatch detected. "
                        "nonaguard.instance_id has been automatically cleared — "
                        "the next sync will re-register this Odoo instance."
                    )
                else:
                    msg = (
                        "Heartbeat rejected (403): %s. "
                        "This usually means the token is linked to a different instance. "
                        "Try clearing 'nonaguard.instance_id' in System Parameters "
                        "or generating a new connector token." % detail
                    )
                self._log_activity("error", "heartbeat", msg)
                _logger.error("NonaGuard: %s", msg)
                return
            if resp.status_code == 401:
                detail = "authentication failed"
                try:
                    detail = resp.json().get("detail", detail)
                except Exception:
                    pass
                msg = (
                    "Heartbeat auth failed (401): %s. "
                    "Check your token in Settings → NonaGuard." % detail
                )
                self._log_activity("error", "heartbeat", msg)
                _logger.error("NonaGuard: %s", msg)
                return

            resp.raise_for_status()
            ICP.set_param("nonaguard.last_heartbeat", fields.Datetime.now())
            ICP.set_param("nonaguard.last_heartbeat_status", "success")
            ICP.set_param("nonaguard.heartbeat_failures", "0")
            _logger.debug("NonaGuard: heartbeat sent")

            # ── Check for queued remote actions ──────────────
            try:
                rdata = resp.json()
                actions_list = rdata.get("pending_actions") or []
                if actions_list:
                    _logger.info(
                        "NonaGuard: executing %d queued action(s)",
                        len(actions_list),
                    )
                    for act in actions_list:
                        act_name = act.get("action", "")
                        act_id = act.get("action_id")
                        act_payload = act.get("payload") or {}
                        self._log_activity(
                            "info", "heartbeat",
                            f"Executing queued action: {act_name}",
                        )
                        self._execute_pending_action(
                            act_name, act_id, act_payload,
                        )
                else:
                    pending = rdata.get("pending_action")
                    if pending:
                        pending_payload = rdata.get("pending_action_payload") or {}
                        _logger.info("NonaGuard: executing queued action '%s'", pending)
                        self._log_activity(
                            "info", "heartbeat",
                            f"Executing queued action: {pending}",
                        )
                        self._execute_pending_action(
                            pending,
                            rdata.get("pending_action_id"),
                            pending_payload,
                        )

                # ── Enforce on-demand-only mode ──
                # Even if SaaS sends a periodic sync_frequency value, keep the
                # connector in manual mode and leave full-sync cron disabled.
                saas_freq = str(rdata.get("sync_frequency") or "").strip().lower()
                current_freq = str(ICP.get_param("nonaguard.sync_frequency", "manual"))
                auto_sync = str(ICP.get_param("nonaguard.auto_sync_enabled", "0")).strip().lower()
                if current_freq != "manual" or auto_sync in ("1", "true", "yes", "on"):
                    ICP.set_param("nonaguard.sync_frequency", "manual")
                    ICP.set_param("nonaguard.auto_sync_enabled", "0")
                    self.env["res.config.settings"].sudo()._apply_sync_frequency_direct("manual")
                    _logger.info("NonaGuard: forced on-demand sync mode (manual, cron disabled)")

                if saas_freq and saas_freq not in ("", "manual", "never"):
                    _logger.info(
                        "NonaGuard: ignoring SaaS sync_frequency='%s' (on-demand mode enforced)",
                        saas_freq,
                    )
            except Exception as action_exc:
                _logger.warning("NonaGuard: failed to execute pending action — %s", action_exc)

        except requests.RequestException as exc:
            # Track consecutive failures for heartbeat circuit breaker.
            # No in-process retry here — heartbeats fire every 5 min naturally.
            try:
                _hb_failures = int(ICP.get_param("nonaguard.heartbeat_failures", "0"))
            except (ValueError, TypeError):
                _hb_failures = 0
            _hb_failures += 1
            ICP.set_param("nonaguard.heartbeat_failures", str(_hb_failures))
            ICP.set_param("nonaguard.last_heartbeat_status", "error")
            ICP.set_param("nonaguard.last_heartbeat_error", str(exc)[:200])
            # When the circuit breaker threshold is reached, stamp last_heartbeat
            # to NOW so the 1-hour throttle window starts from this failed attempt.
            # Without this, last_heartbeat stays at the previous success time and
            # the circuit breaker check (< 3600s) never triggers, allowing every
            # 5-minute retry to proceed even with _hb_failures >= 10.
            if _hb_failures >= 10:
                ICP.set_param(
                    "nonaguard.last_heartbeat",
                    fields.Datetime.to_string(fields.Datetime.now()),
                )
            self._log_activity(
                "warning", "heartbeat",
                "Heartbeat failed (%d consecutive) — %s. "
                "Next attempt at next scheduled interval." % (_hb_failures, exc),
            )
            _logger.warning(
                "NonaGuard: heartbeat failed (%d consecutive) — %s",
                _hb_failures, exc,
            )

    @api.model
    def _execute_pending_action(self, action, action_id=None, payload=None):
        """Execute a queued action received in a heartbeat response.

        This is a safe dispatcher: each action is wrapped in its own
        try/except so a failing action doesn't crash the heartbeat.
        """
        from odoo.addons.nonaguard_connector.controllers.webhook import NonaGuardWebhook as _WH
        wh = _WH()
        payload = payload or {}

        try:
            if action == "trigger_scan":
                scan_id = (payload or {}).get("scan_id") or (payload or {}).get("scanId") or action_id
                self.collect_and_push(scan_id=scan_id)
            elif action == "ping":
                pass  # No-op for heartbeat-dispatched ping
            elif action == "run_diagnostics":
                self.run_diagnostics()
            elif action == "clear_cache":
                wh._action_clear_cache()
            elif action == "get_logs":
                wh._action_get_logs()
            elif action == "list_modules":
                wh._action_list_modules()
            else:
                _logger.warning("NonaGuard: unknown pending action '%s'", action)
        except Exception as exc:
            self._log_activity(
                "warning", "heartbeat",
                f"Pending action '{action}' failed — {exc}",
            )
            _logger.error("NonaGuard: pending action '%s' failed — %s", action, exc)



    @api.model
    def test_connection(self):
        """Test connection to NonaGuard SaaS (called from Settings).

        Returns a dict with ``status`` (``ok`` | ``error``) and ``message``.
        """
        ICP = self.env["ir.config_parameter"].sudo()
        token = self._get_token()

        if not token:
            msg = (
                "No API token configured. Paste your token from "
                "nonaguard.com/dashboard/settings in Settings → NonaGuard."
            )
            _logger.warning("NonaGuard: %s", msg)
            self._log_activity("warning", "connection", msg)
            return {"status": "error", "message": msg}

        local_instance_id = (ICP.get_param("nonaguard.instance_id") or "").strip()
        local_db_name = (self.env.cr.dbname or "").strip()

        try:
            resp = requests.get(
                f"{self._get_api_url()}/collector/ping",
                headers=self._api_headers(token),
                params={
                    "instance_id": local_instance_id,
                    "db_name": local_db_name,
                },
                timeout=10,
                verify=True,
            )
            # Handle plan-gating and auth errors with clear messages
            if resp.status_code == 401:
                detail = "invalid or revoked token"
                try:
                    detail = resp.json().get("detail", detail)
                except Exception as _e:
                    _logger.debug('NonaGuard: %s', _e)
                msg = (
                    "Authentication failed: %s. "
                    "Verify your connector token at nonaguard.com/dashboard/settings." % detail
                )
                self._log_activity("error", "connection", msg)
                return {"status": "error", "message": msg}
            if resp.status_code == 402:
                msg = (
                    "Your NonaGuard plan does not include the Connector Plugin. "
                    "Please upgrade to a Professional plan ($99/mo) or higher at "
                    "nonaguard.com/pricing."
                )
                self._log_activity("warning", "connection", msg)
                return {"status": "error", "message": msg}
            if resp.status_code == 403:
                detail = "access denied"
                try:
                    detail = resp.json().get("detail", detail)
                except Exception as _e:
                    _logger.debug('NonaGuard: %s', _e)
                msg = (
                    "Connector rejected (403): %s. "
                    "Try clearing 'nonaguard.instance_id' in System "
                    "Parameters or generating a new token." % detail
                )
                self._log_activity("error", "connection", msg)
                return {"status": "error", "message": msg}
            resp.raise_for_status()
            data = resp.json()
            msg = data.get("message", "Connection successful")

            token_instance_id = (data.get("token_instance_id") or "").strip()
            token_bound = bool(data.get("token_bound_to_instance"))
            if token_bound and token_instance_id:
                if local_instance_id and token_instance_id != local_instance_id:
                    msg = (
                        "Token mismatch: this API token is already linked to a different "
                        "NonaGuard instance. Please use the correct token for this instance "
                        "or generate a new one at nonaguard.com/dashboard/settings."
                    )
                    self._log_activity("error", "connection", msg)
                    return {"status": "error", "message": msg}
                elif not local_instance_id:
                    # Backend returned 200 (db_name ownership check passed) — this token
                    # is already bound to our own instance. Auto-recover the instance_id
                    # that was cleared (e.g. after a module reinstall or parameter wipe).
                    ICP.set_param("nonaguard.instance_id", token_instance_id)
                    _logger.info(
                        "NonaGuard: instance_id auto-recovered from token binding (%s)",
                        token_instance_id,
                    )

            # Version mismatch detection
            min_version = data.get("min_connector_version")
            current_version = self._get_connector_version()
            if min_version and current_version and current_version != "unknown":
                try:
                    cur_parts = [int(x) for x in current_version.split(".")]
                    min_parts = [int(x) for x in min_version.split(".")]
                    if cur_parts < min_parts:
                        msg += (
                            f" ⚠ Your connector ({current_version}) is older "
                            f"than the recommended version ({min_version}). "
                            f"Please update the module from the Odoo App Store."
                        )
                        self._log_activity(
                            "warning", "connection",
                            f"Connector version {current_version} is below "
                            f"minimum {min_version}",
                        )
                except (ValueError, AttributeError):
                    pass  # Non-standard version strings — skip comparison

            self._log_activity("info", "connection", msg)
            _logger.info("NonaGuard: connection test — %s", msg)
            return {"status": "ok", "message": msg}
        except requests.RequestException as exc:
            hint = self._troubleshoot_hint(exc)
            msg = f"Connection test failed — {exc}"
            if hint:
                msg += f"\n{hint}"
            self._log_activity("error", "connection", msg)
            _logger.error("NonaGuard: %s", msg)
            return {"status": "error", "message": msg}

    @api.model
    def check_health(self):
        """Call the SaaS health endpoint for full connector diagnostic.

        Returns a dict with token status, plan features, instance linkage,
        and actionable recommendations.  Useful for self-service debugging.
        """
        token = self._get_token()
        if not token:
            return {
                "status": "error",
                "message": (
                    "No API token configured. Paste your token from "
                    "nonaguard.com/dashboard/settings in Settings → NonaGuard."
                ),
            }

        try:
            resp = requests.get(
                f"{self._get_api_url()}/collector/health",
                headers=self._api_headers(token),
                timeout=15,
                verify=True,
            )
            if resp.status_code == 401:
                detail = "invalid or revoked token"
                try:
                    detail = resp.json().get("detail", detail)
                except Exception as _e:
                    _logger.debug('NonaGuard: %s', _e)
                return {
                    "status": "error",
                    "message": f"Authentication failed: {detail}",
                }
            resp.raise_for_status()
            data = resp.json()
            issues = data.get("issues", [])
            recs = data.get("recommendations", [])

            if issues:
                summary = "; ".join(issues)
                msg = f"Issues found: {summary}"
                self._log_activity("warning", "health", msg)
            else:
                msg = "All health checks passed — connector is properly configured"
                self._log_activity("info", "health", msg)

            _logger.info("NonaGuard: health check — %s", data.get("status"))
            return {
                "status": data.get("status", "ok"),
                "message": msg,
                "data": data,
            }
        except requests.RequestException as exc:
            hint = self._troubleshoot_hint(exc)
            msg = f"Health check failed — {exc}"
            if hint:
                msg += f"\n{hint}"
            self._log_activity("error", "health", msg)
            _logger.error("NonaGuard: %s", msg)
            return {"status": "error", "message": msg}

    @api.model
    def run_diagnostics(self):
        """Run local diagnostics without contacting the SaaS.

        Returns a dict with diagnostic results suitable for display.
        """
        start = time.time()
        results = {
            "timestamp": fields.Datetime.now().isoformat(),
            "checks": [],
        }

        # 1. API token configured?
        ICP = self.env["ir.config_parameter"].sudo()
        token = ICP.get_param("nonaguard.api_token")
        results["checks"].append({
            "name": "API Token",
            "status": "ok" if token else "error",
            "message": "Configured" if token else "Not configured — paste from nonaguard.com",
        })

        # 2. Sync enabled?
        enabled = self._is_enabled()
        results["checks"].append({
            "name": "Sync Enabled",
            "status": "ok" if enabled else "warning",
            "message": "Active" if enabled else "Disabled — enable in Settings → NonaGuard",
        })

        # 3. Instance registered?
        inst_id = ICP.get_param("nonaguard.instance_id")
        results["checks"].append({
            "name": "Instance Registration",
            "status": "ok" if inst_id else "info",
            "message": f"Registered ({inst_id})" if inst_id else "Will be assigned after first sync",
        })

        # 4. Cron jobs active?
        sync_cron = self.env.ref(
            "nonaguard_connector.ir_cron_nonaguard_sync", raise_if_not_found=False
        )
        hb_cron = self.env.ref(
            "nonaguard_connector.ir_cron_nonaguard_heartbeat", raise_if_not_found=False
        )
        cron_ok = (sync_cron and sync_cron.active) and (hb_cron and hb_cron.active)
        results["checks"].append({
            "name": "Scheduled Jobs",
            "status": "ok" if cron_ok else "warning",
            "message": "All cron jobs active" if cron_ok else "Some cron jobs are inactive — check Technical → Scheduled Actions",
        })

        # 5. Internet connectivity (quick ping)
        try:
            requests.get("https://nonaguard.com", timeout=5, verify=True)
            results["checks"].append({
                "name": "Internet Connectivity",
                "status": "ok",
                "message": "nonaguard.com reachable",
            })
        except Exception:
            results["checks"].append({
                "name": "Internet Connectivity",
                "status": "error",
                "message": "Cannot reach nonaguard.com — check firewall / proxy settings",
            })

        # 6. Custom modules overview
        modules = self._collect_modules()
        analysis = self._analyse_custom_modules(modules)
        results["checks"].append({
            "name": "Custom Modules",
            "status": "info",
            "message": (
                f"{analysis['custom_count']} custom, "
                f"{analysis['oca_count']} OCA, "
                f"{analysis['odoo_count']} Odoo SA"
            ),
        })

        # 7. Security quick scan
        risks = self._collect_security_risks()
        risk_status = "ok" if not risks else ("warning" if len(risks) < 5 else "error")
        results["checks"].append({
            "name": "Security Risks",
            "status": risk_status,
            "message": f"{len(risks)} potential risk(s) found" if risks else "No obvious risks detected",
        })

        results["duration"] = round(time.time() - start, 2)

        self._log_activity(
            "info", "diagnostic",
            f"Diagnostics completed — {len(results['checks'])} checks in {results['duration']}s",
        )
        return results

    # ------------------------------------------------------------------
    # Data collection helpers
    # ------------------------------------------------------------------

    @api.model
    def _collect_modules(self):
        """Collect installed module inventory with classification metadata."""
        modules = (
            self.env["ir.module.module"]
            .sudo()
            .search_read(
                [("state", "in", ["installed", "to upgrade", "to remove"])],
                [
                    "name", "shortdesc", "state", "installed_version",
                    "author", "category_id", "license", "application",
                    "auto_install", "website", "summary",
                ],
                order="name",
            )
        )
        result = []
        for m in modules:
            author = (m.get("author") or "").strip()
            result.append({
                "name": m["name"],
                "display_name": m.get("shortdesc") or "",
                "state": m["state"],
                "version": m.get("installed_version") or "",
                "author": author,
                "category": m["category_id"][1] if m.get("category_id") else "",
                "license": m.get("license") or "",
                "is_app": m.get("application", False),
                "auto_install": m.get("auto_install", False),
                "website": m.get("website") or "",
                "summary": m.get("summary") or "",
                "is_custom": self._is_custom_module(author, m["name"]),
                "is_oca": self._is_oca_module(author),
            })
        return result

    @api.model
    def _collect_permissions(self):
        """Collect access rights summary for security analysis."""
        access_rights = (
            self.env["ir.model.access"]
            .sudo()
            .search_read(
                [],
                [
                    "name", "model_id", "group_id",
                    "perm_read", "perm_write", "perm_create", "perm_unlink",
                ],
            )
        )
        return [
            {
                "name": ar["name"],
                "model": ar["model_id"][1] if ar["model_id"] else "",
                "group": ar["group_id"][1] if ar["group_id"] else "Everyone",
                "read": ar["perm_read"],
                "write": ar["perm_write"],
                "create": ar["perm_create"],
                "delete": ar["perm_unlink"],
                "is_public": not ar["group_id"],
            }
            for ar in access_rights
        ]

    @api.model
    def _collect_system_info(self):
        """Collect non-sensitive system metadata."""
        import odoo

        Users = self.env["res.users"].sudo()
        active_internal = Users.search_count(
            [("active", "=", True), ("share", "=", False)]
        )
        portal_users = Users.search_count(
            [("active", "=", True), ("share", "=", True)]
        )

        # Detect enterprise vs community edition
        edition = "community"
        try:
            ent_mod = (
                self.env["ir.module.module"]
                .sudo()
                .search_count([("name", "=", "enterprise"), ("state", "=", "installed")])
            )
            if ent_mod:
                edition = "enterprise"
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)

        return {
            "odoo_version": odoo.release.version,
            "odoo_version_info": list(odoo.release.version_info),
            "edition": edition,
            "db_name": self.env.cr.dbname,
            "active_users": active_internal,
            "portal_users": portal_users,
            "total_users": Users.search_count([]),
            "company_count": self.env["res.company"].sudo().search_count([]),
            "installed_langs": [
                lang["code"]
                for lang in self.env["res.lang"]
                .sudo()
                .search_read([("active", "=", True)], ["code"])
            ],
            "multi_company": self.env["res.company"].sudo().search_count([]) > 1,
            "server_wide_modules": list(config.get("server_wide_modules") or []) if isinstance(config.get("server_wide_modules") or [], list) else [m.strip() for m in str(config.get("server_wide_modules") or "").split(",") if m.strip()],
            # v9 environment context — used by the backend to calibrate severity levels.
            # Staging/development environments suppress false positives (debug mode, missing
            # backup, etc.) that would be CRITICAL in production but expected in other envs.
            "environment": self.env["ir.config_parameter"].sudo().get_param(
                "nonaguard.environment", "production"
            ),
            # internet_facing — when False (intranet/VPN-only), list_db and proxy_mode
            # findings are downgraded in severity by the backend scanner.
            "internet_facing": self.env["ir.config_parameter"].sudo().get_param(
                "nonaguard.internet_facing", "True"
            ) == "True",
        }

    @api.model
    def _collect_performance_metrics(self):
        """Collect anonymised performance indicators."""
        metrics = {}

        # Cron health: count stuck / overdue cron jobs
        try:
            threshold = fields.Datetime.now() - timedelta(days=1)
            stuck_crons = (
                self.env["ir.cron"]
                .sudo()
                .search_count(
                    [
                        ("active", "=", True),
                        ("nextcall", "<", threshold),
                    ]
                )
            )
            total_crons = self.env["ir.cron"].sudo().search_count(
                [("active", "=", True)]
            )
            metrics["cron_total"] = total_crons
            metrics["cron_overdue"] = stuck_crons
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)
        try:
            Module = self.env["ir.module.module"].sudo()
            metrics["modules_installed"] = Module.search_count(
                [("state", "=", "installed")]
            )
            metrics["modules_to_upgrade"] = Module.search_count(
                [("state", "=", "to upgrade")]
            )
            metrics["modules_to_remove"] = Module.search_count(
                [("state", "=", "to remove")]
            )
            metrics["modules_uninstalled"] = Module.search_count(
                [("state", "=", "uninstalled")]
            )
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)
        rows = self._safe_sql(
            "SELECT COUNT(*), COALESCE(SUM(file_size), 0) "
            "FROM ir_attachment WHERE res_model IS NOT NULL"
        )
        if rows:
            metrics["attachment_count"] = rows[0][0]
            metrics["attachment_size_bytes"] = rows[0][1]

        return metrics

    @api.model
    def _collect_security_risks(self):
        """Identify potential security risks in access configuration."""
        risks = []

        # Public (no-group) write/create/delete permissions
        try:
            # Models that legitimately ship with public (no group_id) write/create ACLs
            # in standard Odoo or widely-used OCA modules. Flagging these causes false
            # positives that inflate severity and reduce signal quality.
            _SAFE_PUBLIC_WRITE = frozenset({
                # Mail / Discuss — public create for chatter, portal threads, channel membership
                "mail.message", "mail.tracking.value", "mail.followers",
                "mail.wizard.invite", "mail.channel", "mail.channel.member",
                "discuss.channel", "discuss.channel.member",
                # Transient models (no data retention risk)
                "portal.wizard", "portal.wizard.user",
                "base.language.install", "change.password.wizard", "base.language.export",
                # Tracking / audit
                "ir.logging", "res.users.log",
                # UTM marketing — public create for website tracking
                "utm.campaign", "utm.medium", "utm.source", "utm.tag",
                # Longpolling bus
                "bus.bus",
                # Portal / feedback
                "rating.rating",
                # Surveys
                "survey.user_input", "survey.user_input.line",
                # Events
                "event.registration",
                # Website visitor analytics
                "website.visitor", "website.track",
                # eLearning
                "slide.channel.partner", "slide.slide.partner",
                # Gamification
                "gamification.badge.user",
            })
            public_write = (
                self.env["ir.model.access"]
                .sudo()
                .search(
                    [
                        ("group_id", "=", False),
                        "|", "|",
                        ("perm_write", "=", True),
                        ("perm_create", "=", True),
                        ("perm_unlink", "=", True),
                    ]
                )
            )
            for acl in public_write:
                model_name = acl.model_id.model if acl.model_id else ""
                # Skip models known to ship with public write ACLs by design
                if model_name in _SAFE_PUBLIC_WRITE:
                    continue
                perms = []
                if acl.perm_write:
                    perms.append("write")
                if acl.perm_create:
                    perms.append("create")
                if acl.perm_unlink:
                    perms.append("delete")
                risks.append({
                    "type": "public_write_access",
                    "severity": "high",
                    "message": (
                        f"Model '{model_name}' has public "
                        f"{'/'.join(perms)} access (rule: {acl.name})"
                    ),
                })
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)
        try:
            admin_group = self.env.ref("base.group_erp_manager", raise_if_not_found=False)
            if admin_group:
                admin_count = len(admin_group.users.filtered(lambda u: u.active))
                if admin_count > 3:
                    risks.append({
                        "type": "excessive_admins",
                        "severity": "medium",
                        "message": (
                            f"{admin_count} users have full admin access. "
                            "Consider limiting to key personnel."
                        ),
                    })
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)

        return risks

    @api.model
    def _collect_deprecation_warnings(self, modules):
        """Detect deprecated modules or practices."""
        warnings = []

        # Check for known deprecated modules
        deprecated_names = {
            "auth_crypt",        # merged into base since 12.0
            "document",          # replaced by attachment improvements
            "pad",               # community deprecated
            "web_kanban_gauge",  # merged into web
            "marketing",         # replaced by marketing_automation
        }
        for m in modules:
            if m["name"] in deprecated_names:
                warnings.append({
                    "type": "deprecated_module",
                    "severity": "low",
                    "module": m["name"],
                    "message": f"Module '{m['name']}' is deprecated or superseded.",
                })

        # Modules without a license declaration
        for m in modules:
            if m.get("is_custom") and not m.get("license"):
                warnings.append({
                    "type": "missing_license",
                    "severity": "info",
                    "module": m["name"],
                    "message": f"Custom module '{m['name']}' has no license declared.",
                })

        return warnings

    # ------------------------------------------------------------------
    # Module classification helpers
    # ------------------------------------------------------------------

    @api.model
    def _analyse_custom_modules(self, modules):
        """Classify modules by origin and produce summary statistics."""
        custom = [m for m in modules if m.get("is_custom")]
        oca = [m for m in modules if m.get("is_oca")]
        odoo_sa = [
            m for m in modules
            if not m.get("is_custom") and not m.get("is_oca")
        ]

        return {
            "custom_count": len(custom),
            "oca_count": len(oca),
            "odoo_count": len(odoo_sa),
            "total": len(modules),
            "custom_modules": [m["name"] for m in custom],
            "custom_without_website": [
                m["name"] for m in custom if not m.get("website")
            ],
            "warnings_count": len([m for m in custom if not m.get("license")]),
        }

    @staticmethod
    def _is_custom_module(author, name):
        """Return True if the module appears to be custom / third-party."""
        if not author:
            return True
        normalised = author.lower().strip()
        if any(v in normalised for v in _KNOWN_VENDORS):
            return False
        # Odoo SA modules usually start with specific prefixes
        if name.startswith(("base", "web", "mail", "hr_", "account_",
                            "sale_", "purchase_", "stock_", "mrp_",
                            "project_", "crm_", "l10n_")):
            return False
        return True

    @staticmethod
    def _is_oca_module(author):
        normalised = (author or "").lower().strip()
        return "oca" in normalised or "odoo community association" in normalised

    # ------------------------------------------------------------------
    # Network helpers
    # ------------------------------------------------------------------

    @api.model
    def _push_with_retry(self, token, payload):
        """Push payload to NonaGuard API with exponential back-off.

        Returns ``(success: bool, data: dict | None, error: str | None)``.
        """
        last_error = None
        for attempt in range(1, MAX_RETRIES + 1):
            try:
                resp = requests.post(
                    f"{self._get_api_url()}/collector/push",
                    json=payload,
                    headers=self._api_headers(token),
                    timeout=20,
                    verify=True,
                )
                # Handle plan-gating and auth errors without retrying
                if resp.status_code == 402:
                    detail = "plan upgrade required"
                    try:
                        detail = resp.json().get("detail", detail)
                    except Exception as _e:
                        _logger.debug('NonaGuard: %s', _e)
                    msg = (
                        "Your NonaGuard plan does not include the Connector "
                        "Plugin. Please upgrade to a Professional plan ($99/mo) or "
                        "higher at nonaguard.com/pricing — %s" % detail
                    )
                    _logger.warning("NonaGuard: %s", msg)
                    return False, None, msg
                if resp.status_code == 401:
                    detail = "invalid or revoked token"
                    try:
                        detail = resp.json().get("detail", detail)
                    except Exception as _e:
                        _logger.debug('NonaGuard: %s', _e)
                    msg = (
                        "Authentication failed: %s. "
                        "Verify your connector token in Settings → NonaGuard." % detail
                    )
                    return False, None, msg
                if resp.status_code == 403:
                    detail = "access denied"
                    try:
                        detail = resp.json().get("detail", detail)
                    except Exception as _e:
                        _logger.debug('NonaGuard: %s', _e)
                    msg = (
                        "Connector rejected (403): %s. "
                        "This may indicate a token/instance mismatch. "
                        "Try clearing 'nonaguard.instance_id' in System "
                        "Parameters or generating a new token." % detail
                    )
                    _logger.error("NonaGuard: %s", msg)
                    return False, None, msg
                if resp.status_code == 422:
                    detail = "data processing error"
                    try:
                        body = resp.json()
                        if isinstance(body, dict):
                            detail_val = body.get("detail", detail)
                            detail = str(detail_val)
                            fields = body.get("fields", [])
                            if isinstance(fields, list) and fields:
                                field_parts = []
                                for f in fields:
                                    if not isinstance(f, dict):
                                        continue
                                    field_name = f.get("field", "")
                                    message = f.get("message", "Invalid value")
                                    if field_name:
                                        field_parts.append("%s: %s" % (field_name, message))
                                if field_parts:
                                    detail = "%s [%s]" % (detail, "; ".join(field_parts))
                    except Exception as _e:
                        _logger.debug('NonaGuard: %s', _e)
                    msg = (
                        "Data validation error: %s. "
                        "Ensure the NonaGuard connector module is up to date." % detail
                    )
                    _logger.error("NonaGuard: %s", msg)
                    return False, None, msg
                if resp.status_code == 400:
                    detail = "payload validation failed"
                    try:
                        body = resp.json()
                        if isinstance(body, dict) and "detail" in body:
                            d = body["detail"]
                            if isinstance(d, dict):
                                errors = d.get("errors", [])
                                detail = "; ".join(
                                    e.get("detail", "") for e in errors if isinstance(e, dict)
                                ) or d.get("message", detail)
                            else:
                                detail = str(d)
                    except Exception as _e:
                        _logger.debug('NonaGuard: %s', _e)
                    msg = (
                        "Payload validation failed: %s. "
                        "Ensure the NonaGuard connector module is up to date." % detail
                    )
                    _logger.error("NonaGuard: %s", msg)
                    return False, None, msg
                # 202 Accepted = async processing (heavy payload)
                if resp.status_code == 202:
                    data = {}
                    try:
                        data = resp.json()
                    except Exception:
                        pass
                    _logger.info(
                        "NonaGuard: data accepted for async processing "
                        "(scan_id=%s, processing_time=%s)",
                        data.get("scan_id", "?"),
                        data.get("processing_time", "?"),
                    )
                    return True, data, None
                resp.raise_for_status()
                data = resp.json()
                # Log processing_time if returned by backend
                proc_time = data.get("processing_time") if isinstance(data, dict) else None
                if proc_time:
                    _logger.info("NonaGuard: backend processing_time=%s", proc_time)
                return True, data, None
            except requests.RequestException as exc:
                last_error = str(exc)
                if attempt < MAX_RETRIES:
                    import random
                    wait = min(RETRY_BACKOFF ** attempt + random.uniform(0, 1), RETRY_MAX_WAIT)
                    _logger.warning(
                        "NonaGuard: attempt %d/%d failed (%s) — retrying in %.1fs",
                        attempt, MAX_RETRIES, exc, wait,
                    )
                    time.sleep(wait)

        return False, None, last_error

    @api.model
    def _api_headers(self, token):
        import uuid as _uuid
        token = self._normalize_connector_token(token)
        return {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-Request-Id": str(_uuid.uuid4())[:12],
            "User-Agent": (
                f"NonaGuardConnector/{self._get_connector_version()} "
                f"Odoo/{self._get_odoo_version()}"
            ),
        }

    # ------------------------------------------------------------------
    # Utility helpers
    # ------------------------------------------------------------------

    @api.model
    def _is_enabled(self):
        """Check if NonaGuard sync is enabled.

        Circuit breaker: after 3 consecutive failures, sync is throttled
        (only allowed once per day) to prevent hammering a down server.
        """
        val = (
            self.env["ir.config_parameter"]
            .sudo()
            .get_param("nonaguard.enabled", "False")
        )
        if str(val).lower() not in ("1", "true"):
            return False

        # Circuit breaker check
        ICP = self.env["ir.config_parameter"].sudo()
        try:
            failures = int(ICP.get_param("nonaguard.consecutive_failures", "0"))
        except (ValueError, TypeError):
            failures = 0
            ICP.set_param("nonaguard.consecutive_failures", "0")
        if failures >= 3:
            last_sync_str = ICP.get_param("nonaguard.last_sync")
            if last_sync_str:
                try:
                    last_sync = fields.Datetime.from_string(last_sync_str)
                    if last_sync and (fields.Datetime.now() - last_sync) < timedelta(days=1):
                        detail = (
                            "Circuit breaker active: %d consecutive sync failures. "
                            "Sync throttled to once per day. Last failure reason: %s. "
                            "Click 'Sync Now' to retry manually."
                            % (failures, ICP.get_param("nonaguard.last_sync_error", "unknown"))
                        )
                        ICP.set_param("nonaguard.last_sync_status_detail", detail)
                        _logger.warning(
                            "NonaGuard: circuit breaker active (%d consecutive failures) "
                            "— throttled to daily sync", failures
                        )
                        return False
                except Exception as _e:
                    _logger.debug('NonaGuard: %s', _e)
        return True

    @api.model
    def _get_odoo_version(self):
        import odoo
        return odoo.release.version

    @api.model
    def _get_connector_version(self):
        """Return the connector module's installed version."""
        try:
            mod = (
                self.env["ir.module.module"]
                .sudo()
                .search([("name", "=", "nonaguard_connector")], limit=1)
            )
            return mod.installed_version if mod else "unknown"
        except Exception:
            return "unknown"

    # ------------------------------------------------------------------
    # Scan & log recording
    # ------------------------------------------------------------------

    @api.model
    def _record_scan(self, status, pulse_score=None, modules_count=0,
                     users_count=0, custom_modules_count=0, warnings_count=0,
                     error_message=None, duration=0.0, summary=None):
        """Record a scan entry in the local history."""
        try:
            self.env["nonaguard.scan"].sudo().create({
                "name": f"Scan {fields.Datetime.now()}",
                "scan_date": fields.Datetime.now(),
                "status": status,
                "pulse_score": pulse_score or 0.0,
                "modules_count": modules_count,
                "users_count": users_count,
                "custom_modules_count": custom_modules_count,
                "warnings_count": warnings_count,
                "error_message": error_message or "",
                "duration": duration,
                "summary": summary or "",
            })
        except Exception as exc:
            _logger.warning("NonaGuard: could not record scan — %s", exc)

    @api.model
    def _log_activity(self, level, category, message):
        """Write a structured log entry to the nonaguard.log model."""
        try:
            self.env["nonaguard.log"].sudo().create({
                "level": level,
                "category": category,
                "message": message,
            })
        except Exception:
            # Fail silently — we don't want log recording to break anything
            pass

    @api.model
    def _build_success_summary(self, api_data, modules_count,
                               warnings_count, recommendations):
        """Build a human-readable summary after a successful sync."""
        grade = api_data.get("grade", "")
        raw_score = api_data.get("pulse_score")
        score_display = str(round(raw_score, 2)) if raw_score is not None else "N/A"
        if grade:
            score_display = f"{score_display} (Grade {grade})"
        lines = [
            f"✓ Synced {modules_count} modules",
            f"✓ Pulse Score: {score_display}",
        ]
        if warnings_count:
            lines.append(f"⚠ {warnings_count} warning(s) detected")
        if recommendations:
            lines.append("Recommendations:")
            for rec in recommendations[:5]:
                if isinstance(rec, dict):
                    lines.append(f"  • {rec.get('action', rec.get('detail', str(rec)))}")
                else:
                    lines.append(f"  • {rec}")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Safe collector wrapper
    # ------------------------------------------------------------------

    @api.model
    def _safe_collect(self, method, *args, **kwargs):
        """Call a collection method, returning empty on failure.

        Uses a DB savepoint so that if a collector issues raw SQL that
        fails, the main transaction is not poisoned (avoids
        ``InFailedSqlTransaction`` on subsequent queries).

        When called inside a ``collect_and_push()`` run (context key
        ``_ng_collection_errors`` is a list), failures are recorded there
        so the payload can signal which metrics are missing.
        """
        cr = self.env.cr
        try:
            cr.execute("SAVEPOINT _ng_safe_collect")
            result = method(*args, **kwargs)
            cr.execute("RELEASE SAVEPOINT _ng_safe_collect")
            return result
        except Exception as exc:
            collector_name = method.__name__
            _logger.warning("NonaGuard: %s failed — %s", collector_name, exc)
            # Track failure so the payload can report partial data
            _errors = self.env.context.get("_ng_collection_errors")
            if isinstance(_errors, list):
                _errors.append("%s: %s" % (collector_name, str(exc)[:120]))
            try:
                cr.execute("ROLLBACK TO SAVEPOINT _ng_safe_collect")
                cr.execute("RELEASE SAVEPOINT _ng_safe_collect")
            except Exception:
                pass
            return {} if "dict" in str(method.__annotations__.get("return", "")) else []

    def _safe_sql(self, query, params=None, context=""):
        """Execute raw SQL inside a savepoint.  Returns rows or ``[]``."""
        cr = self.env.cr
        try:
            cr.execute("SAVEPOINT _ng_safe_sql")
            cr.execute(query, params)
            rows = cr.fetchall()
            cr.execute("RELEASE SAVEPOINT _ng_safe_sql")
            return rows
        except Exception as exc:
            ctx_label = f" in {context}" if context else ""
            _logger.warning("NonaGuard: SQL failed%s — %s", ctx_label, exc)
            try:
                cr.execute("ROLLBACK TO SAVEPOINT _ng_safe_sql")
                cr.execute("RELEASE SAVEPOINT _ng_safe_sql")
            except Exception:
                pass
            try:
                self._log_activity(
                    'error', 'sync',
                    f"Metric collection error{ctx_label}: {exc}"
                )
            except Exception:
                pass
            return []

    @api.model
    def _collect_cached(self, cache_key, ttl_seconds, collector, force=False):
        """Collect with lightweight ICP JSON cache.

        Cache keys are stored in:
        - nonaguard.cache.<cache_key>.data
        - nonaguard.cache.<cache_key>.ts
        """
        ICP = self.env["ir.config_parameter"].sudo()
        key_data = "nonaguard.cache.%s.data" % cache_key
        key_ts = "nonaguard.cache.%s.ts" % cache_key

        if not force:
            try:
                ts_raw = ICP.get_param(key_ts)
                if ts_raw:
                    ts = fields.Datetime.from_string(ts_raw)
                    if ts and (fields.Datetime.now() - ts).total_seconds() < int(ttl_seconds):
                        cached_raw = ICP.get_param(key_data)
                        if cached_raw:
                            return json.loads(cached_raw)
            except Exception:
                pass

        value = self._safe_collect(collector)
        try:
            ICP.set_param(key_data, json.dumps(value, default=str)[:900000])
            ICP.set_param(key_ts, fields.Datetime.now())
        except Exception as exc:
            _logger.debug("NonaGuard: cache write failed (%s) — %s", cache_key, exc)
        return value

    @api.model
    def _collect_source_analysis_with_timeout(self, timeout_seconds=30):
        """Run source analysis with cooperative timeout to avoid long worker blocking."""
        return self.with_context(_ng_source_timeout_seconds=int(timeout_seconds))._collect_source_analysis()

    @api.model
    def _queue_failed_payload(self, payload, error_message=""):
        """Persist one failed payload for retry on next heartbeat."""
        ICP = self.env["ir.config_parameter"].sudo()
        try:
            payload_copy = dict(payload or {})
            # Keep payload compact for config parameter storage.
            payload_copy.pop("source_analysis", None)
            payload_copy["_queued_at"] = fields.Datetime.now().isoformat()
            payload_copy["_queue_error"] = (error_message or "")[:200]
            raw = json.dumps(payload_copy, default=str)
            if len(raw) > 500000:
                payload_copy.pop("pip_dependencies", None)
                raw = json.dumps(payload_copy, default=str)
            ICP.set_param("nonaguard.pending_payload", raw)
        except Exception as exc:
            _logger.debug("NonaGuard: could not queue failed payload — %s", exc)

    @api.model
    def _retry_pending_payload(self, token):
        """Retry queued payload if present and not expired (24h)."""
        ICP = self.env["ir.config_parameter"].sudo()
        raw = ICP.get_param("nonaguard.pending_payload")
        if not raw:
            return
        try:
            payload = json.loads(raw)
        except Exception:
            ICP.set_param("nonaguard.pending_payload", "")
            return

        queued_at = payload.get("_queued_at")
        if queued_at:
            try:
                queued_dt = fields.Datetime.from_string(queued_at)
                if queued_dt and (fields.Datetime.now() - queued_dt).total_seconds() > 86400:
                    ICP.set_param("nonaguard.pending_payload", "")
                    return
            except Exception:
                pass

        payload.pop("_queued_at", None)
        payload.pop("_queue_error", None)
        ok, _, _ = self._push_with_retry(token, payload)
        if ok:
            ICP.set_param("nonaguard.pending_payload", "")

    @api.model
    def _sanitize_payload(self, payload):
        """Validate and sanitize payload before sending to ensure type safety.

        Fixes common issues:
        - Replaces None values with appropriate empty defaults
        - Ensures list fields are lists and dict fields are dicts
        - Strips/truncates module names and version strings
        - Validates critical sub-field types (error_logs counts, postgres bloat lists)
        - Removes non-JSON-serializable values
        - Enforces 5MB payload size limit via aggressive truncation
        """
        import re as _re

        sanitization_warnings: list[str] = []

        # ── Type enforcement: fields the API expects as lists ──
        _list_fields = (
            "modules", "permissions", "security_risks", "deprecation_warnings",
            "compliance_checklist", "config_audit", "cron_health_detail",
            "pip_dependencies", "recent_permission_changes",
            "external_integrations", "dormant_privileged_accounts",
            "record_rules", "group_permissions", "public_routes", "mail_aliases",
        )
        _dict_fields = (
            "system_info", "custom_module_analysis", "performance_metrics",
            "upgrade_readiness", "email_health", "backup_status",
            "user_security_audit", "storage_metrics", "error_logs",
            "postgres_health", "source_analysis", "system_info_deep",
            "ssl_certificate", "auth_attempts", "password_policy",
            "session_config", "security_headers", "attachment_config",
            "log_summary",
        )
        for key in _list_fields:
            val = payload.get(key)
            if val is None:
                payload[key] = []
            elif not isinstance(val, list):
                sanitization_warnings.append(f"{key}: expected list, got {type(val).__name__}")
                payload[key] = list(val) if hasattr(val, "__iter__") else []
        for key in _dict_fields:
            val = payload.get(key)
            if val is None:
                payload[key] = {}
            elif not isinstance(val, dict):
                sanitization_warnings.append(f"{key}: expected dict, got {type(val).__name__}")
                payload[key] = {}

        # ── Validate error_logs sub-fields ──
        el = payload.get("error_logs", {})
        if isinstance(el, dict):
            for count_key in ("critical_count", "error_count"):
                v = el.get(count_key)
                if v is not None and not isinstance(v, int):
                    try:
                        el[count_key] = int(v)
                    except (ValueError, TypeError):
                        el[count_key] = 0
                        sanitization_warnings.append(f"error_logs.{count_key}: coerced to 0")

        # ── Validate postgres_health.bloated_tables ──
        pg = payload.get("postgres_health", {})
        if isinstance(pg, dict):
            bt = pg.get("bloated_tables")
            if bt is not None and not isinstance(bt, list):
                pg["bloated_tables"] = []
                sanitization_warnings.append("postgres_health.bloated_tables: coerced to []")

        # ── Validate odoo_version format ──
        for vf in ("odoo_version", "connector_version"):
            v = payload.get(vf) or ""
            v = str(v).strip()[:30]
            if vf == "odoo_version" and v and not _re.match(r"^\d+\.\d+", v):
                sanitization_warnings.append(f"{vf}: invalid format '{v}', cleared")
                v = ""
            payload[vf] = v

        # ── Sanitize module names (strip whitespace, cap length) ──
        for mod in payload.get("modules", []):
            if isinstance(mod, dict) and "name" in mod:
                mod["name"] = str(mod["name"]).strip()[:128]

        # ── Remove non-JSON-serializable values ──
        def _clean_non_serializable(obj, path=""):
            if isinstance(obj, dict):
                for k in list(obj.keys()):
                    v = obj[k]
                    if isinstance(v, (dict, list)):
                        _clean_non_serializable(v, f"{path}.{k}")
                    elif isinstance(v, (str, int, float, bool, type(None))):
                        pass
                    else:
                        try:
                            json.dumps(v, default=str)
                        except (TypeError, ValueError):
                            sanitization_warnings.append(f"{path}.{k}: non-serializable, removed")
                            del obj[k]
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    if isinstance(item, (dict, list)):
                        _clean_non_serializable(item, f"{path}[{i}]")

        _clean_non_serializable(payload, "payload")

        # ── Defense-in-depth: recursively scrub secret keys from all dicts ──
        _secret_keys = {"password", "passwd", "secret", "api_key", "token",
                        "smtp_password", "db_password", "admin_passwd",
                        "private_key", "credentials", "access_token"}

        def _scrub_secrets(obj):
            """Recursively redact sensitive keys in nested dicts/lists."""
            if isinstance(obj, dict):
                for k in list(obj.keys()):
                    if k.lower() in _secret_keys:
                        obj[k] = "[REDACTED]"
                    else:
                        _scrub_secrets(obj[k])
            elif isinstance(obj, list):
                for item in obj:
                    _scrub_secrets(item)

        for key in _dict_fields:
            d = payload.get(key)
            if isinstance(d, dict):
                _scrub_secrets(d)
        for key in _list_fields:
            lst = payload.get(key)
            if isinstance(lst, list):
                _scrub_secrets(lst)

        # ── Payload size enforcement (5MB limit) ──
        try:
            raw = json.dumps(payload, default=str)
            if len(raw) > 5 * 1024 * 1024:
                sanitization_warnings.append(f"payload_size={len(raw)}B exceeds 5MB, truncating lists")
                # Aggressively truncate the largest list fields
                for key in ("modules", "permissions", "record_rules", "group_permissions", "pip_dependencies"):
                    lst = payload.get(key, [])
                    if isinstance(lst, list) and len(lst) > 200:
                        payload[key] = lst[:200]
        except Exception:
            pass

        # Log sanitization warnings
        if sanitization_warnings:
            for w in sanitization_warnings[:10]:
                self._log_activity("warn", "sanitize", f"Payload sanitized: {w}")
            # Also store in collection_errors for backend visibility
            existing_errors = payload.get("collection_errors", [])
            if not isinstance(existing_errors, list):
                existing_errors = []
            existing_errors.extend([f"sanitize: {w}" for w in sanitization_warnings[:5]])
            payload["collection_errors"] = existing_errors

        return payload

    # ------------------------------------------------------------------
    # New v4 data collectors
    # ------------------------------------------------------------------

    @api.model
    def _collect_compliance_checklist(self):
        """Run a 10-point configuration compliance checklist."""
        ICP = self.env["ir.config_parameter"].sudo()
        checks = []

        # 1. Database list exposed?
        list_db = config.get("list_db", True)
        checks.append({
            "name": "Database List Hidden",
            "key": "list_db",
            "status": "pass" if not list_db else "fail",
            "severity": "critical",
            "current_value": str(list_db),
            "recommended": "False",
            "auto_fixable": False,
        })

        # 2. Admin password changed from default?
        admin_pwd = config.get("admin_passwd", "admin")
        checks.append({
            "name": "Admin Password Changed",
            "key": "admin_passwd",
            "status": "fail" if admin_pwd == "admin" else "pass",
            "severity": "critical",
            "current_value": "default" if admin_pwd == "admin" else "custom",
            "recommended": "Custom strong password",
            "auto_fixable": False,
        })

        # 3. Proxy mode enabled? (important behind reverse proxy)
        proxy_mode = config.get("proxy_mode", False)
        checks.append({
            "name": "Proxy Mode",
            "key": "proxy_mode",
            "status": "pass" if proxy_mode else "warning",
            "severity": "warning",
            "current_value": str(proxy_mode),
            "recommended": "True (if behind reverse proxy)",
            "auto_fixable": False,
        })

        # 4. Workers configured? (0 = threaded mode)
        workers = config.get("workers", 0)
        checks.append({
            "name": "Workers Configured",
            "key": "workers",
            "status": "pass" if workers > 0 else "fail",
            "severity": "critical",
            "current_value": str(workers),
            "recommended": ">= 2",
            "auto_fixable": False,
        })

        # 5. Log level not debug in production
        log_level = config.get("log_level", "info")
        checks.append({
            "name": "Log Level (not debug)",
            "key": "log_level",
            "status": "pass" if log_level != "debug" else "warning",
            "severity": "warning",
            "current_value": log_level,
            "recommended": "info or warning",
            "auto_fixable": False,
        })

        # 6. 2FA module installed?
        totp_installed = bool(
            self.env["ir.module.module"].sudo().search(
                [("name", "=", "auth_totp"), ("state", "=", "installed")], limit=1
            )
        )
        checks.append({
            "name": "2FA Module Installed",
            "key": "auth_totp",
            "status": "pass" if totp_installed else "fail",
            "severity": "critical",
            "current_value": "installed" if totp_installed else "not installed",
            "recommended": "installed",
            "auto_fixable": False,
        })

        # 7. Backup module present?
        backup_mod = bool(
            self.env["ir.module.module"].sudo().search(
                [("name", "=", "auto_backup"), ("state", "=", "installed")], limit=1
            )
        )
        checks.append({
            "name": "Automated Backup Module",
            "key": "auto_backup",
            "status": "pass" if backup_mod else "warning",
            "severity": "warning",
            "current_value": "installed" if backup_mod else "not installed",
            "recommended": "installed",
            "auto_fixable": False,
        })

        # 8. DB max connections limit
        db_maxconn = config.get("db_maxconn", 64)
        checks.append({
            "name": "DB Max Connections",
            "key": "db_maxconn",
            "status": "pass" if db_maxconn >= 32 else "warning",
            "severity": "warning",
            "current_value": str(db_maxconn),
            "recommended": ">= 32",
            "auto_fixable": False,
        })

        # 9. limit_time_real set (not default 120)?
        limit_time = config.get("limit_time_real", 120)
        checks.append({
            "name": "Time Limit Configured",
            "key": "limit_time_real",
            "status": "pass" if limit_time > 120 else "warning",
            "severity": "warning",
            "current_value": str(limit_time),
            "recommended": "> 120",
            "auto_fixable": False,
        })

        # 10. Mail server configured?
        mail_configured = bool(
            self.env["ir.mail_server"].sudo().search([], limit=1)
        )
        checks.append({
            "name": "Outgoing Mail Server",
            "key": "mail_server",
            "status": "pass" if mail_configured else "fail",
            "severity": "critical",
            "current_value": "configured" if mail_configured else "not configured",
            "recommended": "configured",
            "auto_fixable": False,
        })

        return checks

    @api.model
    def _assess_upgrade_readiness(self, modules=None):
        """Assess upgrade readiness towards the next Odoo version.

        Collects:
        - Deprecated/blocking standard modules per target version
        - Custom modules (non-Odoo authors, installed state)
        - Custom views without XML source (Studio/runtime customizations)
        - Custom fields with x_ prefix (Studio/developer fields)
        - Custom reports without XML source
        - Data volume for key models (migration complexity indicator)
        """
        import odoo
        current = int(str(odoo.release.version).split(".")[0])
        target = current + 1

        if modules is None:
            modules = self._collect_modules()

        custom_modules = [m for m in modules if m.get("is_custom")]
        deprecated_count = 0
        blocking_modules = []

        # Known problematic modules per version (aligned with deprecated_modules.json)
        _KNOWN_BLOCKERS = {
            15: ["web_kanban_gauge", "pad", "auth_crypt", "account_cancel", "base_gengo"],
            16: ["web_kanban_gauge", "pad", "account_cancel", "base_gengo"],
            17: ["payment_ogone", "l10n_be_intrastat", "account_cancel", "base_gengo"],
            18: ["payment_ogone", "l10n_be_intrastat"],
            19: ["payment_ogone"],
        }
        blockers = _KNOWN_BLOCKERS.get(current, [])

        for m in modules:
            if m["name"] in blockers:
                deprecated_count += 1
                blocking_modules.append(m["name"])

        # ── Custom views (no XML source = runtime/Studio customizations) ──────
        custom_views_count = 0
        rows = self._safe_sql(
            """
            SELECT COUNT(*) FROM ir_ui_view v
            WHERE v.active = true
            AND v.type IN ('form','tree','list','kanban','search','pivot',
                           'graph','calendar','activity','qweb')
            AND NOT EXISTS (
                SELECT 1 FROM ir_model_data imd
                WHERE imd.model = 'ir.ui.view' AND imd.res_id = v.id
            )
            """
        )
        if rows:
            custom_views_count = int(rows[0][0] or 0)

        # ── Custom fields (x_ prefix = Studio / manual SQL fields) ───────────
        custom_fields_count = 0
        rows = self._safe_sql(
            "SELECT COUNT(*) FROM ir_model_fields "
            "WHERE name LIKE 'x\\_%' AND state = 'manual'"
        )
        if rows:
            custom_fields_count = int(rows[0][0] or 0)

        # ── Custom reports (no XML source) ────────────────────────────────────
        custom_reports_count = 0
        rows = self._safe_sql(
            """
            SELECT COUNT(*) FROM ir_act_report_xml r
            WHERE NOT EXISTS (
                SELECT 1 FROM ir_model_data imd
                WHERE imd.model = 'ir.actions.report' AND imd.res_id = r.id
            )
            """
        )
        if rows:
            custom_reports_count = int(rows[0][0] or 0)

        # ── Data volume: record counts for key models ─────────────────────────
        data_volume = {}
        _volume_queries = [
            ("res.partner",    "SELECT COUNT(*) FROM res_partner WHERE active = true"),
            ("sale.order",     "SELECT COUNT(*) FROM sale_order"),
            ("account.move",   "SELECT COUNT(*) FROM account_move WHERE move_type != 'entry'"),
            ("stock.move",     "SELECT COUNT(*) FROM stock_move WHERE state = 'done'"),
        ]
        if self.env.get("hr.employee") is not None:
            _volume_queries.append(("hr.employee", "SELECT COUNT(*) FROM hr_employee WHERE active = true"))
        if self.env.get("project.task") is not None:
            _volume_queries.append(("project.task", "SELECT COUNT(*) FROM project_task WHERE active = true"))
        if self.env.get("crm.lead") is not None:
            _volume_queries.append(("crm.lead", "SELECT COUNT(*) FROM crm_lead WHERE active = true"))
        for model_name, sql in _volume_queries:
            rows = self._safe_sql(sql)
            if rows and rows[0][0] is not None:
                data_volume[model_name] = int(rows[0][0])

        # ── Effort estimate ───────────────────────────────────────────────────
        custom_risk = len(custom_modules)
        total_records = sum(data_volume.values())
        data_volume_factor = (
            20 if total_records > 500_000
            else 10 if total_records > 100_000
            else 5 if total_records > 20_000
            else 0
        )
        estimated_effort_hours = (
            deprecated_count * 4
            + custom_risk * 8
            + custom_views_count * 2
            + custom_fields_count * 1
            + custom_reports_count * 3
            + data_volume_factor
        )

        # ── Readiness score ───────────────────────────────────────────────────
        readiness_score = int(max(0, 100
            - (deprecated_count * 10)
            - (custom_risk * 2)
            - (min(custom_views_count, 20) * 1)
            - (min(custom_fields_count, 30) * 0.5)
            - (min(custom_reports_count, 10) * 1)
        ))

        return {
            "current_version": f"{current}.0",
            "target_version": f"{target}.0",
            "readiness_score": readiness_score,
            "deprecated_modules_count": deprecated_count,
            "blocking_modules": blocking_modules,
            "custom_modules_count": custom_risk,
            "custom_module_names": [m.get("name", "") for m in custom_modules if m.get("name")][:50],
            "custom_views_count": custom_views_count,
            "custom_fields_count": custom_fields_count,
            "custom_reports_count": custom_reports_count,
            "data_volume": data_volume,
            "estimated_effort_hours": estimated_effort_hours,
            "recommendation": (
                "Ready for upgrade" if readiness_score >= 80
                else "Some preparation needed" if readiness_score >= 50
                else "Significant work required"
            ),
        }

    @api.model
    def _collect_email_health(self):
        """Collect email system health metrics."""
        result = {
            "smtp_configured": False,
            "fetchmail_configured": False,
            "failed_mails": 0,
            "queued_mails": 0,
            "fetchmail_errors": 0,
            "cron_issues": 0,
        }

        try:
            result["smtp_configured"] = bool(
                self.env["ir.mail_server"].sudo().search([], limit=1)
            )
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)

        try:
            if "fetchmail.server" in self.env:
                result["fetchmail_configured"] = bool(
                    self.env["fetchmail.server"].sudo().search(
                        [("state", "=", "done")], limit=1
                    )
                )
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)

        try:
            Mail = self.env["mail.mail"].sudo()
            result["failed_mails"] = Mail.search_count(
                [("state", "=", "exception")]
            )
            result["queued_mails"] = Mail.search_count(
                [("state", "=", "outgoing")]
            )
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)

        return result

    @api.model
    def _collect_backup_status(self):
        """Check backup module presence and last backup info."""
        result = {
            "auto_backup_installed": False,
            "last_backup_age_hours": None,
            "backup_size_mb": None,
        }

        try:
            mod = self.env["ir.module.module"].sudo().search(
                [("name", "=", "auto_backup"), ("state", "=", "installed")], limit=1
            )
            result["auto_backup_installed"] = bool(mod)
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)
        try:
            backup_cron = self.env["ir.cron"].sudo().search(
                [("name", "ilike", "backup")], limit=1
            )
            if backup_cron and backup_cron.lastcall:
                delta = fields.Datetime.now() - backup_cron.lastcall
                result["last_backup_age_hours"] = round(delta.total_seconds() / 3600, 1)
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)

        try:
            backup_cfg = self.env["backup.config"].sudo().search([], limit=1)
            if backup_cfg and hasattr(backup_cfg, "backup_path") and backup_cfg.backup_path:
                backup_path = backup_cfg.backup_path
                if os.path.isdir(backup_path):
                    total_bytes = 0
                    for root, _, files in os.walk(backup_path):
                        for filename in files:
                            file_path = os.path.join(root, filename)
                            try:
                                total_bytes += os.path.getsize(file_path)
                            except Exception:
                                continue
                    result["backup_size_mb"] = round(total_bytes / 1024 / 1024, 2)
        except Exception as _e:
            _logger.debug('NonaGuard: %s', _e)

        return result

    @api.model
    def _collect_config_audit(self):
        """Audit key Odoo server configuration parameters."""
        items = []
        audit_params = {
            "list_db": {"recommended": False, "severity": "critical"},
            "admin_passwd": {"recommended": "non-default", "severity": "critical"},
            "proxy_mode": {"recommended": True, "severity": "warning"},
            "workers": {"recommended": ">0", "severity": "critical"},
            "db_maxconn": {"recommended": ">=32", "severity": "warning"},
            "limit_time_real": {"recommended": ">120", "severity": "warning"},
            "log_level": {"recommended": "info", "severity": "info"},
        }
        _secret_params = {"admin_passwd", "db_password", "smtp_password"}
        for param, meta in audit_params.items():
            value = config.get(param)
            if param in _secret_params:
                display_value = "not set" if value is None else ("default" if value == "admin" else "custom")
            else:
                display_value = str(value) if value is not None else "not set"
            items.append({
                "parameter": param,
                "current_value": display_value,
                "recommended": str(meta["recommended"]),
                "severity": meta["severity"],
            })
        return items

    @api.model
    def _collect_user_security_audit(self):
        """Audit user security practices."""
        Users = self.env["res.users"].sudo()
        result = {
            "total_internal_users": 0,
            "admin_users": 0,
            "inactive_admins": 0,
            "users_without_2fa": 0,
            "shared_accounts_suspected": 0,
        }

        try:
            internal = Users.search([("active", "=", True), ("share", "=", False)])
            result["total_internal_users"] = len(internal)

            admin_group = self.env.ref("base.group_erp_manager", raise_if_not_found=False)
            if admin_group:
                admins = admin_group.users.filtered(lambda u: u.active)
                result["admin_users"] = len(admins)

                # Inactive admins (not logged in for 90 days)
                cutoff = fields.Datetime.now() - timedelta(days=90)
                inactive = admins.filtered(
                    lambda u: not u.login_date or u.login_date < cutoff
                )
                result["inactive_admins"] = len(inactive)

            # 2FA check (auth_totp module)
            if hasattr(Users, "totp_enabled"):
                no_2fa = internal.filtered(lambda u: not u.totp_enabled)
                result["users_without_2fa"] = len(no_2fa)

        except Exception as exc:
            _logger.warning("NonaGuard: user security audit partial failure — %s", exc)

        return result

    @api.model
    def _collect_storage_metrics(self):
        """Collect storage-related metrics."""
        result = {}

        rows = self._safe_sql(
            "SELECT pg_database_size(current_database())"
        )
        if rows:
            result["database_size_bytes"] = rows[0][0]

        rows = self._safe_sql(
            "SELECT COUNT(*), COALESCE(SUM(file_size), 0) "
            "FROM ir_attachment"
        )
        if rows:
            result["attachment_count"] = rows[0][0]
            result["attachment_size_bytes"] = rows[0][1]

        return result

    @api.model
    def _collect_cron_health_detail(self):
        """Collect detailed cron job health information."""
        details = []

        try:
            crons = self.env["ir.cron"].sudo().search([("active", "=", True)])
            now = fields.Datetime.now()
            for cron in crons:
                overdue = False
                overdue_hours = 0
                if cron.nextcall and cron.nextcall < now:
                    overdue = True
                    overdue_hours = round(
                        (now - cron.nextcall).total_seconds() / 3600, 1
                    )

                details.append({
                    "name": cron.name,
                    "model": cron.model_id.model if cron.model_id else "",
                    "interval": f"{cron.interval_number} {cron.interval_type}",
                    "next_call": cron.nextcall.isoformat() if cron.nextcall else None,
                    "last_call": cron.lastcall.isoformat() if cron.lastcall else None,
                    "overdue": overdue,
                    "overdue_hours": overdue_hours,
                })
        except Exception as exc:
            _logger.warning("NonaGuard: cron health detail failed — %s", exc)

        return details

    @api.model
    def _send_scan_ack(self, scan_id, accepted=True, rejection_reason=None):
        """Send scan acknowledgement to SaaS before starting data collection.

        This tells the backend whether the connector will actually run the
        scan, so the polling loop can react immediately:
        - ``accepted``: connector confirmed, extend polling timeout
        - ``rejected``: connector cannot scan, fail immediately
        """
        token = self._get_token()
        if not token:
            return

        payload = {
            "scan_id": scan_id,
            "status": "accepted" if accepted else "rejected",
        }
        if rejection_reason:
            payload["rejection_reason"] = str(rejection_reason)[:500]
        if accepted:
            payload["estimated_completion_seconds"] = 120

        try:
            resp = requests.post(
                f"{self._get_api_url()}/collector/scan-ack",
                json=payload,
                headers=self._api_headers(token),
                timeout=10,
                verify=True,
            )
            resp.raise_for_status()
            _logger.info("NonaGuard: scan ACK sent (scan_id=%s, status=%s)", scan_id, payload["status"])
        except requests.RequestException as exc:
            _logger.warning("NonaGuard: scan ACK failed (scan_id=%s): %s", scan_id, exc)

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    # v5 Collectors — Error Logs & PostgreSQL Health
    # ------------------------------------------------------------------

    @api.model
    def _collect_error_logs(self):
        """Collect recent Odoo error/critical log entries (last 24 hours).

        Returns a dict with aggregated counts and top-20 summarised error patterns.
        """
        import re
        from collections import Counter

        # Patterns to redact from log messages before sending off-instance
        _SENSITIVE_PATTERNS = re.compile(
            r"(password|passwd|secret|token|api_key|authorization"
            r"|bearer|smtp_pass|db_password|private_key"
            r"|access_token|refresh_token|client_secret"
            r"|credentials|session_id)"
            r"\s*[:=]\s*\S+",
            re.IGNORECASE,
        )
        _PATH_PATTERN = re.compile(r"/(?:home|opt|var|etc|usr)/\S+")
        _EMAIL_PATTERN = re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z]{2,}\b",
            re.IGNORECASE,
        )

        def _sanitize(msg: str) -> str:
            msg = _SENSITIVE_PATTERNS.sub(r"\1=***", msg)
            msg = _PATH_PATTERN.sub("[path]", msg)
            msg = _EMAIL_PATTERN.sub("[email]", msg)
            return msg[:80]

        try:
            cutoff = fields.Datetime.now() - timedelta(hours=24)
            logs = (
                self.env["ir.logging"]
                .sudo()
                .search_read(
                    [
                        ("level", "in", ["ERROR", "CRITICAL"]),
                        ("create_date", ">=", cutoff),
                    ],
                    ["level", "name", "message", "path", "func", "line", "create_date"],
                    limit=200,
                    order="create_date desc",
                )
            )

            if not logs:
                return {"critical_count": 0, "error_count": 0, "entries": []}

            # Aggregate counts by severity level
            critical_count = sum(1 for l in logs if (l.get("level") or "").upper() == "CRITICAL")
            error_count = sum(1 for l in logs if (l.get("level") or "").upper() == "ERROR")

            # Summarise: count occurrences of each (name, sanitized message) tuple
            counter = Counter()
            first_seen: dict[tuple, str] = {}
            last_seen: dict[tuple, str] = {}
            for entry in logs:
                key = (
                    entry.get("name", "") or "",
                    _sanitize(entry.get("message") or ""),
                )
                counter[key] += 1
                ts = str(entry.get("create_date", ""))
                if key not in first_seen:
                    first_seen[key] = ts
                last_seen[key] = ts

            summaries = []
            for (logger_name, message_prefix), count in counter.most_common(20):
                summaries.append({
                    "logger": logger_name,
                    "message": message_prefix,
                    "count": count,
                    "first_seen": first_seen.get((logger_name, message_prefix), ""),
                    "last_seen": last_seen.get((logger_name, message_prefix), ""),
                })

            return {
                "critical_count": critical_count,
                "error_count": error_count,
                "entries": summaries,
            }

        except Exception as exc:
            _logger.debug("NonaGuard: _collect_error_logs failed: %s", exc)
            return {"critical_count": 0, "error_count": 0, "entries": []}

    @api.model
    def _collect_log_summary(self):
        """Collect high-level log statistics (all levels) for the last 24 hours.

        Returns total_count, warning_count, and security_events so the
        backend can populate the Log Analysis panel accurately.
        """
        import re

        _SECURITY_KEYWORDS = re.compile(
            r"(login.?fail|access.?denied|invalid.?session|unauthorized|"
            r"forbidden|csrf|brute.?force|blocked|suspicious)",
            re.IGNORECASE,
        )

        try:
            cutoff = fields.Datetime.now() - timedelta(hours=24)
            IrLogging = self.env["ir.logging"].sudo()

            total_count = IrLogging.search_count([("create_date", ">=", cutoff)])
            warning_count = IrLogging.search_count([
                ("level", "=", "WARNING"),
                ("create_date", ">=", cutoff),
            ])

            # Count security-related events from recent logs
            security_events = 0
            try:
                recent = IrLogging.search_read(
                    [("create_date", ">=", cutoff)],
                    ["message"],
                    limit=500,
                    order="create_date desc",
                )
                for entry in recent:
                    msg = entry.get("message") or ""
                    if _SECURITY_KEYWORDS.search(msg):
                        security_events += 1
            except Exception:
                pass

            return {
                "total_count": total_count,
                "warning_count": warning_count,
                "security_events": security_events,
            }
        except Exception as exc:
            _logger.debug("NonaGuard: _collect_log_summary failed: %s", exc)
            return {"total_count": 0, "warning_count": 0, "security_events": 0}

    @api.model
    def _collect_postgres_health(self):
        """Collect PostgreSQL-level health metrics using the Odoo cursor.

        Reads pg_stat_user_tables, pg_settings, and pg_stat_activity to
        surface autovacuum status, dead tuple ratio, and work_mem config.
        Falls back gracefully if pg_stat views are inaccessible.

        Each query runs inside ``_safe_sql`` so a permission error on one
        system view does not abort the transaction for subsequent queries.
        """
        result = {}

        try:
            self.env.cr.execute("SET LOCAL statement_timeout = '5000'")
        except Exception:
            pass

        # ── work_mem setting ──────────────────────────────────────
        rows = self._safe_sql(
            "SELECT setting, unit FROM pg_settings WHERE name = 'work_mem'"
        )
        if rows:
            val, unit = rows[0]
            result["work_mem"] = f"{val}{unit or ''}"
            result["work_mem_kb"] = int(val) * (1024 if unit == "MB" else 1)

        rows = self._safe_sql(
            "SELECT setting FROM pg_settings WHERE name = 'autovacuum'"
        )
        if rows:
            result["autovacuum_enabled"] = rows[0][0] == "on"

        rows = self._safe_sql(
            """
            SELECT
                schemaname || '.' || relname AS table_name,
                n_dead_tup,
                n_live_tup,
                CASE
                    WHEN (n_live_tup + n_dead_tup) > 0
                    THEN ROUND(100.0 * n_dead_tup / (n_live_tup + n_dead_tup), 1)
                    ELSE 0
                END AS dead_pct,
                last_autovacuum,
                last_autoanalyze
            FROM pg_stat_user_tables
            WHERE n_dead_tup > 1000
            ORDER BY dead_pct DESC
            LIMIT 10
            """
        )
        if rows:
            bloated_tables = []
            for table_name, dead, live, dead_pct, last_vac, last_analyze in rows:
                bloated_tables.append({
                    "table": table_name,
                    "dead_tuples": dead,
                    "live_tuples": live,
                    "dead_pct": float(dead_pct),
                    "last_autovacuum": str(last_vac) if last_vac else None,
                    "last_autoanalyze": str(last_analyze) if last_analyze else None,
                })
            result["bloated_tables"] = bloated_tables
            if bloated_tables:
                result["max_dead_tuple_pct"] = max(t["dead_pct"] for t in bloated_tables)

        rows = self._safe_sql(
            """
            SELECT
                ui.schemaname || '.' || ui.relname AS table_name,
                ui.indexrelname AS index_name,
                ui.idx_scan,
                pg_size_pretty(pg_relation_size(ui.indexrelid)) AS index_size
            FROM pg_stat_user_indexes ui
            JOIN pg_stat_user_tables ut
              ON ui.relid = ut.relid
            WHERE ui.idx_scan = 0
              AND ut.n_live_tup > 1000
              AND ui.indexrelname NOT LIKE '%%_pkey'
            ORDER BY pg_relation_size(ui.indexrelid) DESC
            LIMIT 10
            """
        )
        if rows:
            result["unused_indices"] = [
                {"table": r[0], "index": r[1], "scans": r[2], "size": r[3]}
                for r in rows
            ]

        rows = self._safe_sql(
            """
            SELECT count(*) FROM pg_stat_activity
            WHERE state = 'active'
              AND query_start < now() - interval '60 seconds'
              AND query NOT ILIKE '%%pg_stat%%'
            """
        )
        if rows:
            result["long_running_queries"] = rows[0][0]

        # ── Slow queries (pg_stat_statements — optional extension) ────
        ext_rows = self._safe_sql("SELECT to_regclass('pg_stat_statements')")
        if ext_rows and ext_rows[0] and ext_rows[0][0]:
            rows = self._safe_sql(
                """
                SELECT
                    LEFT(query, 200) AS query_preview,
                    round(mean_exec_time::numeric, 2) AS mean_ms,
                    calls,
                    round(total_exec_time::numeric, 0) AS total_ms
                FROM pg_stat_statements
                WHERE mean_exec_time > 500
                  AND query NOT ILIKE '%%pg_stat%%'
                ORDER BY mean_exec_time DESC
                LIMIT 10
                """
            )
            if rows:
                result["slow_queries"] = [
                    {
                        "query": r[0],
                        "mean_ms": float(r[1]),
                        "calls": r[2],
                        "total_ms": float(r[3]),
                    }
                    for r in rows
                ]

        return result

    # ------------------------------------------------------------------
    # Data Quality Collector (v8)
    # ------------------------------------------------------------------

    def _collect_data_quality(self):
        """Collect data quality metrics: partner/product completeness, orphaned records.

        These high-level metrics help identify CRM/ERP hygiene issues
        that don't surface through standard security checks.
        """
        result = {}
        try:
            self.env.cr.execute("SET LOCAL statement_timeout = '8000'")
        except Exception:
            pass

        # Partners without email
        rows = self._safe_sql(
            "SELECT count(*) FROM res_partner WHERE active = true AND (email IS NULL OR email = '')"
        )
        if rows:
            result["partners_without_email"] = rows[0][0]

        # Partners without phone (mobile column removed in Odoo 17)
        rows = self._safe_sql(
            "SELECT count(*) FROM res_partner WHERE active = true AND (phone IS NULL OR phone = '')"
        )
        if rows:
            result["partners_without_phone"] = rows[0][0]

        # Products without sales price (if product_template exists)
        rows = self._safe_sql(
            "SELECT count(*) FROM product_template WHERE active = true AND list_price = 0"
        )
        if rows:
            result["products_without_price"] = rows[0][0]

        # Orphaned stock moves (if stock_move exists)
        rows = self._safe_sql(
            "SELECT count(*) FROM stock_move WHERE state NOT IN ('done', 'cancel') AND date < now() - interval '30 days'"
        )
        if rows:
            result["stale_stock_moves"] = rows[0][0]

        # Sale orders stuck in draft > 90 days (if sale_order exists)
        rows = self._safe_sql(
            "SELECT count(*) FROM sale_order WHERE state = 'draft' AND create_date < now() - interval '90 days'"
        )
        if rows:
            result["stale_draft_orders"] = rows[0][0]

        return result

    # ------------------------------------------------------------------
    # Deep Collectors (v6 — Source Analysis, Pip Dependencies, System Deep)
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Business Health Collector (v10)
    # ------------------------------------------------------------------

    def _collect_business_health(self):
        """Collect accounting and business data quality anomalies.

        All queries are safe, read-only, and guard-checked before running.
        Returns a dict with integer counts; zero values are omitted.
        Each key maps to a human-readable alert in the SaaS/portal layer.
        """
        result = {}
        try:
            self.env.cr.execute("SET LOCAL statement_timeout = '10000'")
        except Exception:
            pass

        # 1. Negative bank balances  ─────────────────────────────────────────
        rows = self._safe_sql(
            """
            SELECT count(*) FROM account_bank_statement_line absl
            JOIN account_bank_statement abs ON abs.id = absl.statement_id
            WHERE absl.amount < 0
            AND abs.date >= now() - interval '90 days'
            """
        )
        if rows and rows[0][0]:
            result["negative_bank_balances"] = int(rows[0][0])

        # 2. Invoices marked paid without a real payment entry ────────────────
        # account_account_type table removed in Odoo 15+; account_type is now a
        # Selection field directly on account_account (value: 'asset_cash' for liquidity).
        rows = self._safe_sql(
            """
            SELECT count(*) FROM account_move am
            WHERE am.move_type IN ('out_invoice', 'in_invoice')
            AND am.state = 'posted'
            AND am.payment_state = 'paid'
            AND NOT EXISTS (
                SELECT 1 FROM account_move_line aml
                WHERE aml.move_id = am.id
                AND aml.account_id IN (
                    SELECT aa.id FROM account_account aa
                    WHERE aa.account_type IN ('asset_cash', 'asset_bank_and_cash')
                )
            )
            """
        )
        if rows and rows[0][0]:
            result["paid_without_payment"] = int(rows[0][0])

        # 3. Unreconciled bank statement lines > 30 days ──────────────────────
        rows = self._safe_sql(
            """
            SELECT count(*)
            FROM account_bank_statement_line absl
            JOIN account_bank_statement abs ON abs.id = absl.statement_id
            WHERE COALESCE(absl.is_reconciled, false) = false
            AND abs.date < now() - interval '30 days'
            """
        )
        if rows and rows[0][0]:
            result["unreconciled_bank_lines"] = int(rows[0][0])

        # 4. Manual journal entries without reference (last 30 days) ──────────
        rows = self._safe_sql(
            """
            SELECT count(*) FROM account_move
            WHERE move_type = 'entry'
            AND state = 'posted'
            AND (ref IS NULL OR ref = '')
            AND date >= now() - interval '30 days'
            """
        )
        if rows and rows[0][0]:
            result["manual_entries_no_ref"] = int(rows[0][0])

        # 5. Overdue customer invoices > 90 days without activity ──────────────
        rows = self._safe_sql(
            """
            SELECT count(*) FROM account_move
            WHERE move_type = 'out_invoice'
            AND state = 'posted'
            AND payment_state NOT IN ('paid', 'in_payment')
            AND invoice_date_due < now() - interval '90 days'
            """
        )
        if rows and rows[0][0]:
            result["overdue_invoices_90"] = int(rows[0][0])

        # 6. Draft stock moves pending > 30 days ───────────────────────────────
        rows = self._safe_sql(
            """
            SELECT count(*) FROM stock_move
            WHERE state NOT IN ('done', 'cancel')
            AND date < now() - interval '30 days'
            """
        )
        if rows and rows[0][0]:
            result["draft_stock_moves"] = int(rows[0][0])

        # 7. Tax lines configured at 0% ────────────────────────────────────────
        rows = self._safe_sql(
            """
            SELECT count(*) FROM account_tax
            WHERE active = true
            AND amount = 0
            AND type_tax_use IN ('sale', 'purchase')
            """
        )
        if rows and rows[0][0]:
            result["tax_lines_zero"] = int(rows[0][0])

        # 8. Users with full accounting permissions ─────────────────────────────
        rows = self._safe_sql(
            """
            SELECT count(DISTINCT ru.id)
            FROM res_users ru
            JOIN res_groups_users_rel rgur ON rgur.uid = ru.id
            JOIN ir_model_data imd ON imd.res_id = rgur.gid
            WHERE ru.active = true
            AND imd.model = 'res.groups'
            AND imd.module = 'account'
            AND imd.name = 'group_account_manager'
            """
        )
        if rows and rows[0][0]:
            result["accounting_users_full_access"] = int(rows[0][0])

        # ── Business pipeline & financial KPIs ──────────────────────────────────────

        # 9. Outstanding receivables (open customer invoices)
        rows = self._safe_sql(
            """
            SELECT COUNT(*), COALESCE(SUM(amount_residual_signed), 0)
            FROM account_move
            WHERE move_type = 'out_invoice'
            AND state = 'posted'
            AND payment_state NOT IN ('paid', 'in_payment')
            """
        )
        if rows and rows[0][0]:
            result["open_receivables_count"] = int(rows[0][0])
            result["open_receivables_amount"] = float(rows[0][1] or 0)

        # 10. Outstanding payables (open vendor bills)
        rows = self._safe_sql(
            """
            SELECT COUNT(*), COALESCE(SUM(amount_residual_signed), 0)
            FROM account_move
            WHERE move_type = 'in_invoice'
            AND state = 'posted'
            AND payment_state NOT IN ('paid', 'in_payment')
            """
        )
        if rows and rows[0][0]:
            result["open_payables_count"] = int(rows[0][0])
            result["open_payables_amount"] = float(rows[0][1] or 0)

        # 11. Revenue last 30 / 90 days (invoiced, posted)
        rows = self._safe_sql(
            """
            SELECT
                COALESCE(SUM(CASE WHEN invoice_date >= now() - interval '30 days'
                    THEN amount_untaxed_signed ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN invoice_date >= now() - interval '90 days'
                    THEN amount_untaxed_signed ELSE 0 END), 0)
            FROM account_move
            WHERE move_type = 'out_invoice'
            AND state = 'posted'
            AND invoice_date >= now() - interval '90 days'
            """
        )
        if rows and (rows[0][0] or rows[0][1]):
            result["revenue_30d"] = float(rows[0][0] or 0)
            result["revenue_90d"] = float(rows[0][1] or 0)

        # 12. Sales pipeline (open quotations + confirmed orders)
        rows = self._safe_sql(
            """
            SELECT COUNT(*), COALESCE(SUM(amount_total), 0)
            FROM sale_order
            WHERE state IN ('draft', 'sent', 'sale')
            """
        )
        if rows and rows[0][0]:
            result["sales_pipeline_count"] = int(rows[0][0])
            result["sales_pipeline_amount"] = float(rows[0][1] or 0)

        # 13. CRM opportunities pipeline
        if self.env.get("crm.lead") is not None:
            rows = self._safe_sql(
                """
                SELECT COUNT(*), COALESCE(SUM(expected_revenue), 0)
                FROM crm_lead
                WHERE active = true
                AND type = 'opportunity'
                """
            )
            if rows and rows[0][0]:
                result["crm_pipeline_count"] = int(rows[0][0])
                result["crm_pipeline_amount"] = float(rows[0][1] or 0)

        # 14. Products with negative stock on-hand
        rows = self._safe_sql(
            """
            SELECT COUNT(DISTINCT product_id)
            FROM stock_quant
            WHERE quantity < 0
            AND location_id IN (
                SELECT id FROM stock_location WHERE usage = 'internal'
            )
            """
        )
        if rows and rows[0][0]:
            result["negative_stock_products"] = int(rows[0][0])

        # 15. Purchase orders pending receipt > 30 days
        if self.env.get("purchase.order") is not None:
            rows = self._safe_sql(
                """
                SELECT COUNT(*)
                FROM purchase_order po
                WHERE po.state IN ('purchase', 'done')
                AND po.date_approve < now() - interval '30 days'
                AND EXISTS (
                    SELECT 1 FROM purchase_order_line pol
                    WHERE pol.order_id = po.id
                    AND pol.product_qty > pol.qty_received
                )
                """
            )
            if rows and rows[0][0]:
                result["po_pending_receipt"] = int(rows[0][0])

        return result

    # ------------------------------------------------------------------
    # v11 — Accounting Health Checks
    # ------------------------------------------------------------------

    def _collect_accounting_health(self):
        """Collect structured accounting health data for the SaaS backend.

        Performs 5 read-only ORM checks that expose hidden financial risks:
          1. lock_dates           — Are period/fiscal lock dates configured?
          2. draft_invoices       — Invoices in Draft state for >30 days
          3. unreconciled_bank_lines — Unreconciled bank lines older than 30 days
          4. inventory_valuation  — Mixed costing methods across product categories
          5. accounting_segregation — Users with unsegregated full accounting access

        All checks are silently skipped if the relevant Odoo module is not
        installed or if the model does not exist in this database.

        Returns a dict; each key is only present if data was collected.
        Gating to Agency+ plan is enforced on the SaaS backend, not here.
        """
        from datetime import date, timedelta

        result = {}
        today = date.today()
        cutoff = today - timedelta(days=30)

        # Guard helper: check if a model exists in the environment
        def _model_exists(model_name):
            try:
                return model_name in self.env
            except Exception:
                return False

        # ── 1. Lock dates ────────────────────────────────────────────────────
        try:
            Company = self.env["res.company"].sudo()
            companies = Company.search([])
            companies_data = []
            any_missing = False
            for company in companies:
                # period_lock_date = lock for non-advisors (accounting close)
                # fiscalyear_lock_date = fiscal year lock (advisory lock)
                acct_lock = getattr(company, "period_lock_date", None)
                fiscal_lock = getattr(company, "fiscalyear_lock_date", None)
                acct_configured = bool(acct_lock)
                fiscal_configured = bool(fiscal_lock)
                if not acct_configured or not fiscal_configured:
                    any_missing = True
                companies_data.append({
                    "company_name": company.name or "?",
                    "account_lock_date": str(acct_lock) if acct_lock else None,
                    "fiscal_lock_date": str(fiscal_lock) if fiscal_lock else None,
                    "account_lock_configured": acct_configured,
                    "fiscal_lock_configured": fiscal_configured,
                })
            result["lock_dates"] = {
                "companies": companies_data,
                "any_missing_locks": any_missing,
                "company_count": len(companies_data),
            }
        except Exception as e:
            _logger.debug("NonaGuard: _collect_accounting_health lock_dates skipped: %s", e)

        # ── 2. Draft invoices older than 30 days ─────────────────────────────
        if _model_exists("account.move"):
            try:
                Move = self.env["account.move"].sudo()
                old_drafts = Move.search([
                    ("state", "=", "draft"),
                    ("invoice_date", "<", cutoff.strftime("%Y-%m-%d")),
                    ("move_type", "in", [
                        "out_invoice", "in_invoice",
                        "out_refund", "in_refund",
                    ]),
                ])
                if old_drafts:
                    # Breakdown by move_type
                    breakdown = {}
                    for move in old_drafts:
                        mtype = move.move_type or "other"
                        breakdown[mtype] = breakdown.get(mtype, 0) + 1
                    oldest = min(
                        m.invoice_date for m in old_drafts if m.invoice_date
                    ) if any(m.invoice_date for m in old_drafts) else None
                    result["draft_invoices"] = {
                        "total_count": len(old_drafts),
                        "oldest_date": str(oldest) if oldest else None,
                        "breakdown": [
                            {"move_type": k, "count": v}
                            for k, v in breakdown.items()
                        ],
                    }
                else:
                    result["draft_invoices"] = {"total_count": 0}
            except Exception as e:
                _logger.debug("NonaGuard: _collect_accounting_health draft_invoices skipped: %s", e)

        # ── 3. Unreconciled bank statement lines older than 30 days ──────────
        if _model_exists("account.bank.statement.line"):
            try:
                StmtLine = self.env["account.bank.statement.line"].sudo()
                unreconciled = StmtLine.search([
                    ("is_reconciled", "=", False),
                    ("date", "<", cutoff.strftime("%Y-%m-%d")),
                ])
                if unreconciled:
                    oldest = min(l.date for l in unreconciled if l.date) if any(l.date for l in unreconciled) else None
                    result["unreconciled_bank_lines"] = {
                        "total_count": len(unreconciled),
                        "oldest_date": str(oldest) if oldest else None,
                    }
                else:
                    result["unreconciled_bank_lines"] = {"total_count": 0}
            except Exception as e:
                _logger.debug("NonaGuard: _collect_accounting_health unreconciled skipped: %s", e)

        # ── 4. Inventory valuation / costing methods ──────────────────────────
        if _model_exists("product.category"):
            try:
                ProdCat = self.env["product.category"].sudo()
                categories = ProdCat.search([])
                methods = {}
                automated_count = 0
                manual_count = 0
                for cat in categories:
                    method = getattr(cat, "property_cost_method", None) or "standard"
                    methods[method] = methods.get(method, 0) + 1
                    valuation = getattr(cat, "property_valuation", None) or "manual_periodic"
                    if valuation == "real_time":
                        automated_count += 1
                    else:
                        manual_count += 1
                mixed = len([v for v in methods.values() if v > 0]) > 1
                result["inventory_valuation"] = {
                    "methods": methods,
                    "mixed_methods": mixed,
                    "automated_count": automated_count,
                    "manual_count": manual_count,
                    "total_categories": len(categories),
                }
            except Exception as e:
                _logger.debug("NonaGuard: _collect_accounting_health inventory_valuation skipped: %s", e)

        # ── 5. Accounting segregation of duties ───────────────────────────────
        try:
            Group = self.env["res.groups"].sudo()
            # Find accounting manager group (XML ID: account.group_account_manager)
            IrModel = self.env["ir.model.data"].sudo()
            manager_group = None
            invoice_group = None
            try:
                rec = IrModel.search([
                    ("module", "=", "account"),
                    ("name", "=", "group_account_manager"),
                    ("model", "=", "res.groups"),
                ], limit=1)
                if rec:
                    manager_group = Group.browse(rec.res_id)
            except Exception:
                pass
            try:
                rec = IrModel.search([
                    ("module", "=", "account"),
                    ("name", "=", "group_account_invoice"),
                    ("model", "=", "res.groups"),
                ], limit=1)
                if rec:
                    invoice_group = Group.browse(rec.res_id)
            except Exception:
                pass

            full_access_users = []
            seen_ids = set()

            for grp, flag in [(manager_group, "has_manager"), (invoice_group, "has_invoice")]:
                if grp:
                    for user in (grp.users or []):
                        if user.active and user.id not in seen_ids:
                            seen_ids.add(user.id)
                            full_access_users.append({
                                "name": user.name or "",
                                "login": user.login or "",
                                "has_manager": bool(manager_group and user in manager_group.users),
                                "has_invoice": bool(invoice_group and user in invoice_group.users),
                            })

            # Sanitize logins before sending
            sanitized = [
                {
                    "name": u["name"][:80],
                    "login": u["login"][:80],
                    "has_manager": u["has_manager"],
                    "has_invoice": u["has_invoice"],
                }
                for u in full_access_users[:10]
            ]
            result["accounting_segregation"] = {
                "full_access_user_count": len(full_access_users),
                "users": sanitized,
            }
        except Exception as e:
            _logger.debug("NonaGuard: _collect_accounting_health segregation skipped: %s", e)

        # ── 6. Zero-rate tax lines (ACC-006) ─────────────────────────────────
        # Posted invoice lines with 0% tax are suspicious unless intentional.
        if _model_exists("account.move.line"):
            try:
                MoveLine = self.env["account.move.line"].sudo()
                zero_tax_lines = MoveLine.search([
                    ("move_id.state", "=", "posted"),
                    ("tax_ids", "=", False),
                    ("move_id.move_type", "in", [
                        "out_invoice", "in_invoice",
                        "out_refund", "in_refund",
                    ]),
                    ("account_id.user_type_id.internal_group", "in", [
                        "income", "expense",
                    ]),
                ], limit=200)
                result["zero_tax_lines"] = {
                    "count": len(zero_tax_lines),
                    "sample_moves": list({m.move_id.name for m in zero_tax_lines[:20] if m.move_id.name})[:10],
                }
            except Exception as e:
                _logger.debug("NonaGuard: _collect_accounting_health zero_tax_lines skipped: %s", e)

        # ── 7. Overdue receivables > 90 days (ACC-007) ───────────────────────
        if _model_exists("account.move"):
            try:
                cutoff_90 = today - timedelta(days=90)
                Move = self.env["account.move"].sudo()
                overdue = Move.search([
                    ("state", "=", "posted"),
                    ("move_type", "in", ["out_invoice", "out_refund"]),
                    ("payment_state", "not in", ["paid", "reversed", "in_payment"]),
                    ("invoice_date_due", "<", cutoff_90.strftime("%Y-%m-%d")),
                ])
                total_overdue = sum(
                    (m.amount_residual or 0.0) for m in overdue
                )
                result["overdue_receivables"] = {
                    "count": len(overdue),
                    "total_amount": round(total_overdue, 2),
                    "oldest_due_date": str(min(
                        (m.invoice_date_due for m in overdue if m.invoice_date_due),
                        default=None,
                    )) if overdue else None,
                }
            except Exception as e:
                _logger.debug("NonaGuard: _collect_accounting_health overdue_receivables skipped: %s", e)

        # ── 8. Partners without payment terms (ACC-008) ──────────────────────
        if _model_exists("res.partner"):
            try:
                Partner = self.env["res.partner"].sudo()
                active_commercial = Partner.search([
                    ("active", "=", True),
                    ("is_company", "=", True),
                    ("customer_rank", ">", 0),
                    ("property_payment_term_id", "=", False),
                ], limit=500)
                active_vendor = Partner.search([
                    ("active", "=", True),
                    ("is_company", "=", True),
                    ("supplier_rank", ">", 0),
                    ("property_supplier_payment_term_id", "=", False),
                ], limit=500)
                result["partners_no_payment_terms"] = {
                    "customers_missing": len(active_commercial),
                    "vendors_missing": len(active_vendor),
                    "total_missing": len(active_commercial) + len(active_vendor),
                }
            except Exception as e:
                _logger.debug("NonaGuard: _collect_accounting_health partners_no_payment_terms skipped: %s", e)

        # ── 9. Stale draft journal entries > 30 days (ACC-009) ───────────────
        if _model_exists("account.move"):
            try:
                Move = self.env["account.move"].sudo()
                stale_drafts = Move.search([
                    ("state", "=", "draft"),
                    ("move_type", "=", "entry"),
                    ("date", "<", cutoff.strftime("%Y-%m-%d")),
                ])
                result["draft_journal_entries"] = {
                    "count": len(stale_drafts),
                    "oldest_date": str(min(
                        (m.date for m in stale_drafts if m.date), default=None,
                    )) if stale_drafts else None,
                }
            except Exception as e:
                _logger.debug("NonaGuard: _collect_accounting_health draft_journal_entries skipped: %s", e)

        # ── 10. Exchange rate freshness (ACC-010) ─────────────────────────────
        if _model_exists("res.currency.rate"):
            try:
                CurrRate = self.env["res.currency.rate"].sudo()
                Currency = self.env["res.currency"].sudo()
                active_fx = Currency.search([
                    ("active", "=", True),
                    ("name", "!=", self.env.company.currency_id.name),
                ])
                stale_currencies = []
                cutoff_7 = today - timedelta(days=7)
                for currency in active_fx:
                    latest_rate = CurrRate.search([
                        ("currency_id", "=", currency.id),
                    ], order="name desc", limit=1)
                    if not latest_rate or latest_rate.name < cutoff_7:
                        stale_currencies.append(currency.name)
                result["exchange_rates"] = {
                    "stale_currencies": stale_currencies,
                    "stale_count": len(stale_currencies),
                    "active_fx_count": len(active_fx),
                }
            except Exception as e:
                _logger.debug("NonaGuard: _collect_accounting_health exchange_rates skipped: %s", e)

        # ── 11. Pending expense reports > 30 days (ACC-011) ──────────────────
        if _model_exists("hr.expense.sheet"):
            try:
                Sheet = self.env["hr.expense.sheet"].sudo()
                pending = Sheet.search([
                    ("state", "in", ["submit", "approve"]),
                    ("create_date", "<",
                        (datetime.combine(cutoff, datetime.min.time())).strftime("%Y-%m-%d")),
                ])
                result["pending_expenses"] = {
                    "count": len(pending),
                    "oldest_date": str(min(
                        (s.create_date.date() for s in pending if s.create_date),
                        default=None,
                    )) if pending else None,
                }
            except Exception as e:
                _logger.debug("NonaGuard: _collect_accounting_health pending_expenses skipped: %s", e)

        # ── 12. Analytic account coverage (ACC-012) ───────────────────────────
        # Only relevant when analytic accounting plan is active.
        if _model_exists("account.analytic.plan"):
            try:
                AnalyticPlan = self.env["account.analytic.plan"].sudo()
                plans = AnalyticPlan.search([], limit=1)  # any plan configured?
                if plans:
                    MoveLine = self.env["account.move.line"].sudo()
                    missing = MoveLine.search([
                        ("move_id.state", "=", "posted"),
                        ("analytic_distribution", "=", False),
                        ("account_id.user_type_id.internal_group", "in", [
                            "income", "expense",
                        ]),
                        ("move_id.date", ">=", cutoff.strftime("%Y-%m-%d")),
                    ], limit=500)
                    result["analytic_missing"] = {
                        "lines_without_analytic": len(missing),
                        "analytic_plan_active": True,
                    }
                else:
                    result["analytic_missing"] = {
                        "lines_without_analytic": 0,
                        "analytic_plan_active": False,
                    }
            except Exception as e:
                _logger.debug("NonaGuard: _collect_accounting_health analytic_missing skipped: %s", e)

        return result

    # ------------------------------------------------------------------
    # Deep Collectors (v6 — Source Analysis, Pip Dependencies, System Deep)
    # ------------------------------------------------------------------

    def _collect_source_analysis(self):
        """Collect and pre-analyze source code from custom modules.

        Reads Python files, XML views, and security CSVs from custom addons.
        Performs lightweight AST analysis on the connector side to extract
        function signatures, class hierarchies, dangerous patterns, and
        import graphs — reducing payload size vs. sending raw source.

        Returns:
            dict with 'modules' (per-module analysis), 'summary', 'dangerous_patterns'
        """
        import ast as _ast
        import glob as _glob

        result = {
            "modules": [],
            "summary": {"total_files_analyzed": 0, "total_patterns_found": 0, "timed_out": False},
            "dangerous_patterns": [],
        }

        timeout_seconds = int(self.env.context.get("_ng_source_timeout_seconds", 0) or 0)
        started_at = time.monotonic()

        try:
            addons_paths = config.get("addons_path", "").split(",")
        except Exception:
            return result

        # Identify custom modules from module analysis
        IrModule = self.env["ir.module.module"].sudo()
        installed = IrModule.search([("state", "=", "installed")])
        custom_modules = []
        for mod in installed:
            author = (mod.author or "").lower()
            if not any(kw in author for kw in [
                "odoo s.a", "odoo sa", "oca", "odoo community",
                "openerp", "odoo, odoo community"
            ]):
                custom_modules.append(mod.name)

        if not custom_modules:
            return result

        MAX_MODULES = 30
        MAX_FILES_PER_MODULE = 50
        MAX_FILE_SIZE = 500 * 1024  # 500KB

        analyzed_count = 0
        for mod_name in custom_modules[:MAX_MODULES]:
            if timeout_seconds and (time.monotonic() - started_at) > timeout_seconds:
                result["summary"]["timed_out"] = True
                break
            mod_path = None
            for ap in addons_paths:
                ap = ap.strip()
                candidate = os.path.join(ap, mod_name)
                if os.path.isdir(candidate):
                    mod_path = candidate
                    break

            if not mod_path:
                continue

            mod_analysis = {
                "name": mod_name,
                "files": [],
                "classes": [],
                "functions": [],
                "imports": [],
                "dangerous_patterns": [],
                "xml_views": [],
                "manifest": {},
            }

            # Read __manifest__.py
            manifest_path = os.path.join(mod_path, "__manifest__.py")
            if os.path.isfile(manifest_path):
                try:
                    with open(manifest_path, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read(MAX_FILE_SIZE)
                    tree = _ast.parse(content, filename=manifest_path)
                    # Extract the dict literal from the manifest
                    for node in _ast.walk(tree):
                        if isinstance(node, _ast.Dict):
                            mod_analysis["manifest"] = {
                                "depends": [],
                                "data": [],
                                "installable": True,
                            }
                            for k, v in zip(node.keys, node.values):
                                if isinstance(k, _ast.Constant) and k.value == "depends":
                                    if isinstance(v, (_ast.List, _ast.Tuple)):
                                        mod_analysis["manifest"]["depends"] = [
                                            el.value for el in v.elts
                                            if isinstance(el, _ast.Constant)
                                        ]
                            break
                except Exception:
                    pass

            # Analyze Python files
            py_files = _glob.glob(os.path.join(mod_path, "**", "*.py"), recursive=True)
            file_count = 0
            for py_file in py_files[:MAX_FILES_PER_MODULE]:
                if timeout_seconds and (time.monotonic() - started_at) > timeout_seconds:
                    result["summary"]["timed_out"] = True
                    break
                try:
                    size = os.path.getsize(py_file)
                    if size > MAX_FILE_SIZE or size == 0:
                        continue

                    with open(py_file, "r", encoding="utf-8", errors="replace") as f:
                        source = f.read()

                    rel_path = os.path.relpath(py_file, mod_path)
                    file_info = {"path": rel_path, "size": size, "patterns": []}

                    try:
                        tree = _ast.parse(source, filename=rel_path)
                        self._ast_extract_info(tree, rel_path, mod_analysis, file_info)
                    except SyntaxError:
                        file_info["patterns"].append({
                            "type": "syntax_error",
                            "line": 0,
                            "severity": "medium",
                            "description": "Python syntax error in file",
                        })

                    mod_analysis["files"].append(file_info)
                    file_count += 1
                except Exception:
                    continue

            # Analyze XML views (check for t-raw, unsafe JS, etc.)
            xml_files = _glob.glob(os.path.join(mod_path, "**", "*.xml"), recursive=True)
            for xml_file in xml_files[:20]:
                if timeout_seconds and (time.monotonic() - started_at) > timeout_seconds:
                    result["summary"]["timed_out"] = True
                    break
                try:
                    size = os.path.getsize(xml_file)
                    if size > MAX_FILE_SIZE or size == 0:
                        continue
                    with open(xml_file, "r", encoding="utf-8", errors="replace") as f:
                        content = f.read()
                    rel_path = os.path.relpath(xml_file, mod_path)
                    view_info = {"path": rel_path, "patterns": []}

                    # Simple pattern detection for XML
                    for i, line in enumerate(content.splitlines(), 1):
                        if "t-raw" in line:
                            view_info["patterns"].append({
                                "type": "unsafe_t_raw",
                                "line": i,
                                "severity": "high",
                                "description": "Unescaped t-raw in QWeb template",
                            })
                        if "javascript:" in line.lower():
                            view_info["patterns"].append({
                                "type": "inline_javascript",
                                "line": i,
                                "severity": "medium",
                                "description": "Inline javascript: handler in XML",
                            })

                    if view_info["patterns"]:
                        mod_analysis["xml_views"].append(view_info)
                except Exception:
                    continue

            # Collect security CSV
            security_csv = os.path.join(mod_path, "security", "ir.model.access.csv")
            if os.path.isfile(security_csv):
                try:
                    with open(security_csv, "r", encoding="utf-8", errors="replace") as f:
                        mod_analysis["access_csv_lines"] = len(f.readlines()) - 1  # minus header
                except Exception:
                    pass

            analyzed_count += file_count
            # Flatten dangerous patterns to top level
            for p in mod_analysis["dangerous_patterns"]:
                p["module"] = mod_name
                result["dangerous_patterns"].append(p)

            result["modules"].append(mod_analysis)

        result["summary"]["total_files_analyzed"] = analyzed_count
        result["summary"]["total_patterns_found"] = len(result["dangerous_patterns"])
        result["summary"]["modules_analyzed"] = len(result["modules"])

        return result

    def _ast_extract_info(self, tree, rel_path, mod_analysis, file_info):
        """Extract classes, functions, imports, and dangerous patterns from AST."""
        import ast as _ast

        for node in _ast.walk(tree):
            # Classes
            if isinstance(node, _ast.ClassDef):
                class_info = {"name": node.name, "file": rel_path, "line": node.lineno}
                bases = []
                for base in node.bases:
                    if isinstance(base, _ast.Attribute):
                        bases.append(f"{getattr(base.value, 'id', '?')}.{base.attr}")
                    elif isinstance(base, _ast.Name):
                        bases.append(base.id)
                class_info["bases"] = bases
                mod_analysis["classes"].append(class_info)

            # Functions/methods
            elif isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                decorators = []
                for dec in node.decorator_list:
                    if isinstance(dec, _ast.Attribute):
                        decorators.append(f"{getattr(dec.value, 'id', '?')}.{dec.attr}")
                    elif isinstance(dec, _ast.Name):
                        decorators.append(dec.id)
                    elif isinstance(dec, _ast.Call):
                        func = dec.func
                        if isinstance(func, _ast.Attribute):
                            decorators.append(f"{getattr(func.value, 'id', '?')}.{func.attr}")
                mod_analysis["functions"].append({
                    "name": node.name,
                    "file": rel_path,
                    "line": node.lineno,
                    "decorators": decorators,
                })

            # Imports
            elif isinstance(node, _ast.Import):
                for alias in node.names:
                    mod_analysis["imports"].append(alias.name)
            elif isinstance(node, _ast.ImportFrom):
                if node.module:
                    mod_analysis["imports"].append(node.module)

            # ── Dangerous pattern detection ──
            elif isinstance(node, _ast.Call):
                func = node.func
                func_name = ""
                if isinstance(func, _ast.Name):
                    func_name = func.id
                elif isinstance(func, _ast.Attribute):
                    func_name = func.attr

                # eval() / exec()
                if func_name in ("eval", "exec"):
                    # Allow safe_eval
                    if isinstance(func, _ast.Attribute):
                        parent = getattr(func.value, "id", "")
                        if parent in ("safe_eval", "tools"):
                            continue
                    pattern = {
                        "type": "dangerous_eval_exec",
                        "line": node.lineno,
                        "severity": "critical",
                        "description": f"Use of {func_name}() — potential code injection",
                        "file": rel_path,
                    }
                    file_info["patterns"].append(pattern)
                    mod_analysis["dangerous_patterns"].append(pattern)

                # sudo() without access check
                elif func_name == "sudo":
                    pattern = {
                        "type": "sudo_usage",
                        "line": node.lineno,
                        "severity": "medium",
                        "description": "sudo() call — verify access control is checked before this point",
                        "file": rel_path,
                    }
                    file_info["patterns"].append(pattern)

                # Raw SQL
                elif func_name == "execute" and isinstance(func, _ast.Attribute):
                    parent_id = getattr(func.value, "attr", getattr(func.value, "id", ""))
                    if parent_id in ("cr", "cursor"):
                        # Check if using string formatting
                        if node.args:
                            arg = node.args[0]
                            is_formatted = isinstance(arg, (_ast.JoinedStr, _ast.BinOp))
                            if is_formatted or (isinstance(arg, _ast.Call) and
                                    isinstance(getattr(arg.func, "attr", None), str) and
                                    getattr(arg.func, "attr", "") == "format"):
                                pattern = {
                                    "type": "sql_injection_risk",
                                    "line": node.lineno,
                                    "severity": "critical",
                                    "description": "Raw SQL with string formatting — SQL injection risk",
                                    "file": rel_path,
                                }
                                file_info["patterns"].append(pattern)
                                mod_analysis["dangerous_patterns"].append(pattern)

                # pickle.loads / yaml.load
                elif func_name in ("loads", "load"):
                    if isinstance(func, _ast.Attribute):
                        parent = getattr(func.value, "id", "")
                        if parent == "pickle":
                            pattern = {
                                "type": "unsafe_deserialization",
                                "line": node.lineno,
                                "severity": "critical",
                                "description": "pickle.loads() — unsafe deserialization",
                                "file": rel_path,
                            }
                            file_info["patterns"].append(pattern)
                            mod_analysis["dangerous_patterns"].append(pattern)
                        elif parent == "yaml" and func_name == "load":
                            # Check if Loader=SafeLoader is used
                            has_safe = any(
                                (isinstance(kw.value, _ast.Attribute) and kw.value.attr == "SafeLoader")
                                or (isinstance(kw.value, _ast.Name) and kw.value.id == "SafeLoader")
                                for kw in node.keywords if kw.arg == "Loader"
                            )
                            if not has_safe:
                                pattern = {
                                    "type": "unsafe_yaml_load",
                                    "line": node.lineno,
                                    "severity": "critical",
                                    "description": "yaml.load() without SafeLoader",
                                    "file": rel_path,
                                }
                                file_info["patterns"].append(pattern)
                                mod_analysis["dangerous_patterns"].append(pattern)

        # Check for hardcoded secrets in assignments
        for node in _ast.walk(tree):
            if isinstance(node, _ast.Assign):
                for target in node.targets:
                    name = ""
                    if isinstance(target, _ast.Name):
                        name = target.id.lower()
                    elif isinstance(target, _ast.Attribute):
                        name = target.attr.lower()
                    if any(kw in name for kw in ("password", "secret", "api_key", "token", "private_key")):
                        if isinstance(node.value, _ast.Constant) and isinstance(node.value.value, str):
                            if len(node.value.value) > 4 and node.value.value not in ("", "False", "None"):
                                pattern = {
                                    "type": "hardcoded_secret",
                                    "line": node.lineno,
                                    "severity": "high",
                                    "description": f"Potential hardcoded secret in '{name}'",
                                    "file": rel_path,
                                }
                                file_info["patterns"].append(pattern)
                                mod_analysis["dangerous_patterns"].append(pattern)

    def _collect_pip_dependencies(self):
        """Collect installed Python packages and versions.

        Uses importlib.metadata (Python 3.8+) to enumerate all installed
        packages in the Odoo environment, including their versions,
        dependencies, and locations.

        Returns:
            list of dicts with name, version, requires, location
        """
        packages = []
        MAX_PACKAGES = 1000

        try:
            from importlib.metadata import distributions
            seen = set()
            for dist in distributions():
                name = dist.metadata.get("Name", "")
                if not name or name in seen:
                    continue
                seen.add(name)
                version = dist.metadata.get("Version", "")
                requires = []
                try:
                    raw_requires = dist.requires or []
                    for r in raw_requires[:20]:
                        # Strip extras and version specifiers for summary
                        dep_name = r.split(";")[0].split("[")[0].split("<")[0].split(">")[0].split("=")[0].split("!")[0].strip()
                        if dep_name:
                            requires.append(dep_name)
                except Exception:
                    pass

                packages.append({
                    "name": name,
                    "version": version,
                    "requires": requires,
                })

                if len(packages) >= MAX_PACKAGES:
                    break
        except ImportError:
            # Fallback for Python < 3.8
            try:
                import pkg_resources
                for dist in pkg_resources.working_set:
                    packages.append({
                        "name": dist.project_name,
                        "version": dist.version,
                        "requires": [str(r) for r in dist.requires()[:20]],
                    })
                    if len(packages) >= MAX_PACKAGES:
                        break
            except Exception:
                pass
        except Exception as e:
            _logger.debug("NonaGuard: pip dependency collection failed: %s", e)

        return packages

    def _collect_system_info_deep(self):
        """Collect deep system-level information.

        Extends the basic system_info with OS details, Python version,
        Odoo configuration file values (workers, limits), and PostgreSQL
        version/settings.

        Returns:
            dict with python_version, os_info, odoo_config, pg_version, pg_settings
        """
        import platform
        import sys

        result = {
            "python_version": sys.version,
            "os_info": {
                "system": platform.system(),
                "release": platform.release(),
                "machine": platform.machine(),
                "processor": platform.processor(),
            },
            "odoo_config": {},
            "pg_version": "",
            "pg_settings": {},
        }

        # Odoo config values (security-safe subset)
        for key in _SAFE_CONFIG_KEYS:
            try:
                lower_key = (key or "").lower()
                if any(fragment in lower_key for fragment in _SENSITIVE_KEY_FRAGMENTS):
                    continue
                val = config.get(key)
                if val is not None:
                    result["odoo_config"][key] = str(val) if not isinstance(val, (int, float, bool)) else val
            except Exception:
                pass

        # PostgreSQL version
        rows = self._safe_sql("SELECT version()")
        if rows:
            result["pg_version"] = rows[0][0]

        # PostgreSQL settings
        pg_settings_keys = [
            "max_connections", "shared_buffers", "effective_cache_size",
            "work_mem", "maintenance_work_mem", "wal_buffers",
            "random_page_cost", "effective_io_concurrency",
            "autovacuum", "log_min_duration_statement",
        ]
        for setting in pg_settings_keys:
            rows = self._safe_sql(
                "SELECT setting, unit FROM pg_settings WHERE name = %s",
                (setting,),
            )
            if rows:
                result["pg_settings"][setting] = {
                    "value": rows[0][0],
                    "unit": rows[0][1] or "",
                }

        return result


    # ── v7 security collectors ──────────────────────────────────────────────

    def _collect_ssl_certificate(self):
        """Check SSL certificate validity for the Odoo base URL."""
        import ssl
        import socket
        import datetime
        result = {"enabled": False, "expires_in_days": None, "issuer": "", "error": ""}
        try:
            base_url = self.env["ir.config_parameter"].sudo().get_param("web.base.url", "")
            from urllib.parse import urlparse
            parsed = urlparse(base_url)
            host = parsed.hostname or ""
            port = parsed.port or 443
            if not host or parsed.scheme != "https":
                result["error"] = "base_url is not HTTPS"
                return result
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as conn:
                    cert = conn.getpeercert()
            expires_str = cert.get("notAfter", "")
            if expires_str:
                expires_dt = datetime.datetime.strptime(expires_str, "%b %d %H:%M:%S %Y %Z")
                result["expires_in_days"] = (expires_dt - datetime.datetime.utcnow()).days
            issuer_dict = dict(x[0] for x in cert.get("issuer", []))
            result["issuer"] = issuer_dict.get("organizationName", "")
            result["enabled"] = True
        except Exception as e:
            result["error"] = str(e)
        return result

    def _collect_auth_attempts(self):
        """Count failed login attempts in the last 24 hours from ir.logging."""
        import datetime
        result = {"failed_24h": 0}
        try:
            cutoff = (datetime.datetime.utcnow() - datetime.timedelta(hours=24)).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            domain = [
                ("level", "=", "WARNING"),
                ("create_date", ">=", cutoff),
                ("message", "ilike", "login"),
            ]
            result["failed_24h"] = self.env["ir.logging"].sudo().search_count(domain)
        except Exception:
            pass
        return result

    def _collect_password_policy(self):
        """Collect password policy and 2FA enforcement configuration."""
        result = {
            "min_password_length": 0,
            "totp_enforced": False,
            "totp_available": False,
            "policy_module_installed": False,
        }
        try:
            installed = set(
                self.env["ir.module.module"]
                .sudo()
                .search([("state", "=", "installed")])
                .mapped("name")
            )
            result["policy_module_installed"] = (
                "auth_password_policy" in installed or "auth_strong_password" in installed
            )
            result["totp_available"] = "auth_totp" in installed
            if result["totp_available"]:
                enforce_param = self.env["ir.config_parameter"].sudo().get_param(
                    "auth_totp.policy", "optional"
                )
                result["totp_enforced"] = enforce_param == "mandatory"
            min_len = self.env["ir.config_parameter"].sudo().get_param(
                "auth_password_policy.minlength", "0"
            )
            result["min_password_length"] = int(min_len)
        except Exception:
            pass
        return result

    def _collect_recent_permission_changes(self):
        """Return ir.rule and ir.model.access records modified in the last 7 days."""
        import datetime
        cutoff = (datetime.datetime.utcnow() - datetime.timedelta(days=7)).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        result = []
        try:
            rules = self.env["ir.rule"].sudo().search([("write_date", ">=", cutoff)], limit=50)
            result.extend([
                {
                    "type": "ir.rule",
                    "name": r.name,
                    "model": r.model_id.model if r.model_id else "",
                    "action": "updated",
                    "domain_force": r.domain_force or "",
                    "write_date": r.write_date.isoformat() if r.write_date else "",
                }
                for r in rules
            ])
            accesses = self.env["ir.model.access"].sudo().search(
                [("write_date", ">=", cutoff)], limit=50
            )
            result.extend([
                {
                    "type": "ir.model.access",
                    "name": a.name,
                    "model": a.model_id.model if a.model_id else "",
                    "group": a.group_id.full_name if a.group_id else "Everyone",
                    "action": "updated",
                    "write_date": a.write_date.isoformat() if a.write_date else "",
                }
                for a in accesses
            ])
        except Exception:
            pass
        return result

    def _collect_external_integrations(self):
        """Find automated actions/webhooks calling insecure HTTP endpoints."""
        result = []
        try:
            automations = self.env["base.automation"].sudo().search([], limit=200)
            for auto in automations:
                url = getattr(auto, "webhook_url", None) or ""
                result.append(
                    {
                        "name": auto.name,
                        "type": "automation",
                        "url": url,
                        "insecure_http": bool(url and url.startswith("http://")),
                    }
                )
        except Exception:
            pass
        return result

    def _collect_dormant_privileged_accounts(self):
        """Find privileged users who have not logged in for 90+ days."""
        import datetime
        import hashlib
        cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=90)
        result = []
        privileged_xmlids = [
            "base.group_system",
            "base.group_erp_manager",
            "base.group_no_one",
            "account.group_account_manager",
            "sales_team.group_sale_manager",
            "purchase.group_purchase_manager",
        ]
        try:
            privileged_ids = set()
            for xmlid in privileged_xmlids:
                try:
                    group = self.env.ref(xmlid, raise_if_not_found=False)
                    if group:
                        privileged_ids.update(group.users.ids)
                except Exception:
                    pass
            if not privileged_ids:
                return []
            users = self.env["res.users"].sudo().browse(list(privileged_ids)).filtered(
                lambda u: u.active and not u.share
            )
            for user in users:
                last_login = user.login_date
                if not last_login or last_login < cutoff:
                    # GDPR: do not send real name/email — use non-reversible hash
                    login_hash = hashlib.sha256(user.login.encode()).hexdigest()[:16]
                    days_inactive = None
                    if last_login:
                        days_inactive = (datetime.datetime.utcnow() - last_login).days
                    result.append(
                        {
                            "login_hash": login_hash,
                            "last_login": last_login.isoformat() if last_login else None,
                            "days_inactive": days_inactive,
                        }
                    )
        except Exception:
            pass
        return result

    def _collect_session_config(self):
        """Collect session security configuration and base URL security posture."""
        result = {
            "base_url": "",
            "base_url_is_https": False,
            "session_lifespan_hours": None,
            "proxy_mode": False,
            "list_db_exposed": False,
        }
        try:
            base_url = self.env["ir.config_parameter"].sudo().get_param("web.base.url", "")
            result["base_url"] = base_url
            result["base_url_is_https"] = base_url.startswith("https://")
            session_age = self.env["ir.config_parameter"].sudo().get_param(
                "web.session.lifespan", None
            )
            if session_age:
                result["session_lifespan_hours"] = int(session_age) // 3600
            import odoo.tools.config as odoo_cfg
            result["proxy_mode"] = bool(odoo_cfg.config.get("proxy_mode", False))
            result["list_db_exposed"] = bool(odoo_cfg.config.get("list_db", True))
        except Exception:
            pass
        return result

    def _collect_security_headers(self):
        """Collect HTTP security headers from configured base_url."""
        result = {
            "x_frame_options": "",
            "x_content_type_options": "",
            "strict_transport_security": "",
            "content_security_policy_present": False,
            "referrer_policy": "",
            "x_xss_protection": "",
        }
        try:
            base_url = self.env["ir.config_parameter"].sudo().get_param("web.base.url", "")
            if not base_url:
                return result
            resp = requests.head(base_url, timeout=5, allow_redirects=True, verify=True)
            headers = resp.headers or {}
            result["x_frame_options"] = headers.get("X-Frame-Options", "")
            result["x_content_type_options"] = headers.get("X-Content-Type-Options", "")
            result["strict_transport_security"] = headers.get("Strict-Transport-Security", "")
            result["content_security_policy_present"] = bool(headers.get("Content-Security-Policy", ""))
            result["referrer_policy"] = headers.get("Referrer-Policy", "")
            result["x_xss_protection"] = headers.get("X-XSS-Protection", "")
        except Exception:
            pass
        return result

    def _collect_record_rules(self):
        """Collect current active record rules (ir.rule) with groups and domains."""
        result = []
        try:
            rules = self.env["ir.rule"].sudo().search([("active", "=", True)], limit=500)
            for rule in rules:
                result.append(
                    {
                        "name": rule.name,
                        "model": rule.model_id.model if rule.model_id else "",
                        "global": not bool(rule.groups),
                        "domain_force": rule.domain_force or "",
                        "groups": rule.groups.mapped("full_name") if rule.groups else [],
                    }
                )
        except Exception:
            pass
        return result

    def _collect_group_permissions(self):
        """Collect group-level ACL matrix grouped by model."""
        result = []
        try:
            groups = self.env["res.groups"].sudo().search([], limit=200)
            Access = self.env["ir.model.access"].sudo()
            for group in groups:
                group_accesses = Access.search([("group_id", "=", group.id)], limit=1000)
                models = []
                model_count = 0
                for acc in group_accesses:
                    if not acc.model_id:
                        continue
                    models.append(
                        {
                            "model": acc.model_id.model,
                            "read": bool(acc.perm_read),
                            "write": bool(acc.perm_write),
                            "create": bool(acc.perm_create),
                            "delete": bool(acc.perm_unlink),
                        }
                    )
                    model_count += 1
                    if model_count >= 50:
                        break
                result.append(
                    {
                        "name": group.name,
                        "full_name": group.full_name,
                        "models": models,
                    }
                )
        except Exception:
            pass
        return result

    def _collect_public_routes(self):
        """Collect route surface exposed by controllers with auth/method metadata."""
        result = []
        try:
            ir_http = self.env["ir.http"].sudo()
            routes = []
            if hasattr(ir_http, "_generate_routing_rules"):
                routes = ir_http._generate_routing_rules(modules=None, converters=None)
            for rule in routes[:300]:
                endpoint = getattr(rule, "endpoint", None)
                route = getattr(rule, "rule", "")
                methods = sorted(list(getattr(rule, "methods", set()) or []))
                auth = "public"
                website = False
                cors = ""
                routing = getattr(endpoint, "routing", None)
                if isinstance(routing, dict):
                    auth = routing.get("auth", "public")
                    website = bool(routing.get("website", False))
                    cors = routing.get("cors") or ""
                result.append(
                    {
                        "route": route,
                        "auth": auth,
                        "methods": methods,
                        "website": website,
                        "cors": cors,
                    }
                )
        except Exception:
            pass
        return result

    def _collect_mail_aliases(self):
        """Collect configured mail aliases and exposure mode."""
        result = []
        try:
            aliases = self.env["mail.alias"].sudo().search([], limit=100)
            for alias in aliases:
                model_name = ""
                if alias.alias_model_id:
                    model_name = alias.alias_model_id.model
                result.append(
                    {
                        "alias_name": alias.alias_name,
                        "alias_model": model_name,
                        "alias_contact": alias.alias_contact,
                        "is_public": alias.alias_contact == "everyone",
                    }
                )
        except Exception:
            pass
        return result

    def _collect_attachment_config(self):
        """Collect attachment storage mode and related config."""
        result = {
            "location": "",
            "filestore_path": "",
            "external_storage_modules": [],
        }
        try:
            ICP = self.env["ir.config_parameter"].sudo()
            result["location"] = ICP.get_param("ir_attachment.location", "file")
            data_dir = config.get("data_dir") or ""
            db_name = self.env.cr.dbname or ""
            if data_dir and db_name:
                result["filestore_path"] = os.path.join(data_dir, "filestore", db_name)
            installed = set(
                self.env["ir.module.module"].sudo().search([("state", "=", "installed")]).mapped("name")
            )
            for mod_name in ("attachment_s3", "fs_attachment", "storage_backend", "document_ftp"):
                if mod_name in installed:
                    result["external_storage_modules"].append(mod_name)
        except Exception:
            pass
        return result

    # ── v9 agency collectors ──────────────────────────────────────────────────

    @api.model
    def _collect_custom_fields(self):
        """Audit custom fields added to standard Odoo models.

        Returns a summary of every ir.model.fields record with ``state='manual'``
        so the scanner can flag high-risk field types (binary, html, char with
        large size) on sensitive models and detect fields that shadow native ones.
        """
        try:
            fields_data = (
                self.env["ir.model.fields"]
                .sudo()
                .search_read(
                    [("state", "=", "manual")],
                    ["name", "field_description", "model_id", "ttype",
                     "required", "readonly", "store", "index",
                     "size", "groups"],
                )
            )
        except Exception:
            return {"total": 0, "by_model": {}, "high_risk": []}

        _SENSITIVE_MODELS = {
            "res.users", "res.groups", "account.move", "account.payment",
            "hr.employee", "hr.payslip", "payment.provider",
            "ir.config_parameter", "ir.rule", "ir.model.access",
        }
        _HIGH_RISK_TTYPES = {"binary", "html", "text"}

        by_model = {}
        high_risk = []

        for f in fields_data:
            model_name = f["model_id"][1] if f.get("model_id") else "unknown"
            by_model.setdefault(model_name, 0)
            by_model[model_name] += 1

            is_sensitive_model = model_name in _SENSITIVE_MODELS
            is_risky_type = f.get("ttype") in _HIGH_RISK_TTYPES
            is_large = f.get("ttype") == "char" and (f.get("size") or 0) > 2048

            if is_sensitive_model or is_risky_type or is_large:
                high_risk.append({
                    "model": model_name,
                    "field": f["name"],
                    "type": f.get("ttype", ""),
                    "label": f.get("field_description", ""),
                    "stored": f.get("store", True),
                    "indexed": f.get("index", False),
                    "groups": f.get("groups", []),
                    "risk_reason": (
                        "sensitive_model" if is_sensitive_model
                        else "risky_field_type" if is_risky_type
                        else "oversized_char"
                    ),
                })

        return {
            "total": len(fields_data),
            "by_model": by_model,
            "high_risk": high_risk[:200],
        }

    @api.model
    def _collect_view_customizations(self):
        """Collect inherited/customized views added by custom/OCA modules.

        Flags: inherited views on security-critical forms (res.users, res.groups),
        views that inject JavaScript (<script> tags), views with t-raw directives,
        and views with sudo-elevating server actions.
        """
        try:
            views = (
                self.env["ir.ui.view"]
                .sudo()
                .search_read(
                    [("inherit_id", "!=", False), ("active", "=", True)],
                    ["name", "model", "arch_db", "inherit_id", "priority",
                     "website_published", "key"],
                )
            )
        except Exception:
            return {"total": 0, "security_risks": [], "by_model": {}}

        _SENSITIVE_VIEW_MODELS = {
            "res.users", "res.groups", "ir.rule", "ir.model.access",
            "res.config.settings",
        }

        by_model = {}
        security_risks = []

        for v in views:
            model = v.get("model", "") or ""
            by_model.setdefault(model, 0)
            by_model[model] += 1

            arch = v.get("arch_db", "") or ""
            has_script = "<script" in arch.lower()
            has_t_raw = "t-raw" in arch or "t-out" in arch
            is_sensitive = model in _SENSITIVE_VIEW_MODELS

            if has_script or has_t_raw or is_sensitive:
                security_risks.append({
                    "view_name": v.get("name", ""),
                    "model": model,
                    "key": v.get("key", ""),
                    "inherit": v["inherit_id"][1] if v.get("inherit_id") else "",
                    "has_script_tag": has_script,
                    "has_t_raw": has_t_raw,
                    "on_sensitive_model": is_sensitive,
                    "published": v.get("website_published", False),
                })

        return {
            "total": len(views),
            "by_model": by_model,
            "security_risks": security_risks[:200],
        }

    @api.model
    def _collect_integration_audit(self):
        """Audit third-party integration touch-points for credential exposure.

        Collects: outgoing mail servers (SMTP credentials), incoming mail servers,
        payment providers, ir.config_parameter keys that look like API keys or
        tokens, and active webhook/webhook-like server actions.
        """
        result = {
            "outgoing_mail_servers": [],
            "incoming_mail_servers": [],
            "payment_providers": [],
            "suspicious_config_params": [],
            "server_action_webhooks": [],
        }

        # ── Outgoing mail ─────────────────────────────────────────────────────
        try:
            smtp_servers = (
                self.env["ir.mail_server"]
                .sudo()
                .search_read(
                    [], ["name", "smtp_host", "smtp_port", "smtp_encryption",
                         "smtp_user", "active"],
                )
            )
            for s in smtp_servers:
                result["outgoing_mail_servers"].append({
                    "name": s.get("name", ""),
                    "host": s.get("smtp_host", ""),
                    "port": s.get("smtp_port"),
                    "encryption": s.get("smtp_encryption", "none"),
                    "has_user": bool(s.get("smtp_user")),
                    "active": s.get("active", True),
                })
        except Exception:
            pass

        # ── Incoming mail ─────────────────────────────────────────────────────
        try:
            fetch_servers = (
                self.env["fetchmail.server"]
                .sudo()
                .search_read(
                    [], ["name", "server", "server_type", "port", "is_ssl",
                         "user", "active"],
                )
            )
            for s in fetch_servers:
                result["incoming_mail_servers"].append({
                    "name": s.get("name", ""),
                    "server": s.get("server", ""),
                    "type": s.get("server_type", ""),
                    "port": s.get("port"),
                    "ssl": s.get("is_ssl", False),
                    "has_user": bool(s.get("user")),
                    "active": s.get("active", True),
                })
        except Exception:
            pass

        # ── Payment providers ─────────────────────────────────────────────────
        try:
            providers_model = "payment.provider" if "payment.provider" in self.env else "payment.acquirer"
            providers = (
                self.env[providers_model]
                .sudo()
                .search_read(
                    [("state", "!=", "disabled")],
                    ["name", "state", "company_id"],
                )
            )
            for p in providers:
                result["payment_providers"].append({
                    "name": p.get("name", ""),
                    "state": p.get("state", ""),
                    "company": p["company_id"][1] if p.get("company_id") else "",
                })
        except Exception:
            pass

        # ── Suspicious ir.config_parameter keys ──────────────────────────────
        try:
            import re as _re
            _SECRET_PATTERN = _re.compile(
                r"(api.?key|secret|token|password|credential|auth|oauth|webhook)",
                _re.IGNORECASE,
            )
            params = (
                self.env["ir.config_parameter"]
                .sudo()
                .search_read([], ["key"])
            )
            for p in params:
                key = p.get("key", "")
                if _SECRET_PATTERN.search(key) and not key.startswith("nonaguard."):
                    result["suspicious_config_params"].append({"key": key})
        except Exception:
            pass

        # ── Server actions that look like webhooks ────────────────────────────
        try:
            webhook_actions = (
                self.env["ir.actions.server"]
                .sudo()
                .search_read(
                    [("state", "in", ["code", "webhook"])],
                    ["name", "model_name", "state"],
                    limit=50,
                )
            )
            for a in webhook_actions:
                result["server_action_webhooks"].append({
                    "name": a.get("name", ""),
                    "model": a.get("model_name", ""),
                    "type": a.get("state", ""),
                })
        except Exception:
            pass

        return result

    @api.model
    def _collect_multicompany_audit(self):
        """Audit multi-company data isolation configuration.

        Checks: how many companies exist, which models have no company-scoped
        record rules (potential cross-company leaks), and whether company-level
        security parameters are correctly configured.
        """
        result = {
            "company_count": 0,
            "companies": [],
            "models_without_company_rules": [],
            "shared_models_risky": [],
            "multi_company_active": False,
        }

        # ── Company inventory ─────────────────────────────────────────────────
        try:
            companies = (
                self.env["res.company"]
                .sudo()
                .search_read([], ["name", "currency_id", "country_id"])
            )
            result["company_count"] = len(companies)
            result["multi_company_active"] = len(companies) > 1
            result["companies"] = [
                {
                    "name": c["name"],
                    "currency": c["currency_id"][1] if c.get("currency_id") else "",
                    "country": c["country_id"][1] if c.get("country_id") else "",
                }
                for c in companies[:20]
            ]
        except Exception:
            return result

        if not result["multi_company_active"]:
            # Single company: no isolation risk
            return result

        # ── Check sensitive models for company-scoped record rules ────────────
        try:
            rules = (
                self.env["ir.rule"]
                .sudo()
                .search_read(
                    [["active", "=", True]],
                    ["model_id", "domain_force"],
                    limit=2000,
                )
            )
        except Exception:
            return result

        # Extract which models have at least one domain referencing company_id
        models_with_company_rule = set()
        for rule in rules:
            model_name = rule["model_id"][1] if rule.get("model_id") else ""
            domain = rule.get("domain_force", "") or ""
            if "company_id" in domain or "company_ids" in domain:
                models_with_company_rule.add(model_name)

        _COMPANY_SENSITIVE = [
            "account.move", "account.payment", "sale.order", "purchase.order",
            "stock.picking", "hr.employee", "hr.payslip", "account.analytic.line",
            "res.partner", "product.pricelist", "account.fiscal.position",
        ]

        for model in _COMPANY_SENSITIVE:
            if model not in models_with_company_rule:
                try:
                    # Only flag if the model actually exists
                    if model in self.env:
                        result["models_without_company_rules"].append(model)
                except Exception:
                    pass

        return result

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    @api.model
    def cleanup_old_data(self):
        """Remove scan & log entries older than 90 days (called by cron)."""
        cutoff = fields.Datetime.now() - timedelta(days=90)

        old_scans = self.env["nonaguard.scan"].sudo().search(
            [("scan_date", "<", cutoff)]
        )
        if old_scans:
            count = len(old_scans)
            old_scans.unlink()
            _logger.info("NonaGuard: cleaned up %d old scan records", count)

        old_logs = self.env["nonaguard.log"].sudo().search(
            [("create_date", "<", cutoff)]
        )
        if old_logs:
            count = len(old_logs)
            old_logs.unlink()
            _logger.info("NonaGuard: cleaned up %d old log records", count)
