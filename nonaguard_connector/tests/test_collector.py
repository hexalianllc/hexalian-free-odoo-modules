# -*- coding: utf-8 -*-
# Part of NonaGuard. See LICENSE file for full copyright and licensing details.

from unittest.mock import patch, MagicMock

from odoo.tests.common import TransactionCase


class TestNonaGuardCollector(TransactionCase):
    """Test cases for the NonaGuard data collector."""

    def setUp(self):
        super().setUp()
        self.Collector = self.env["nonaguard.collector"]
        self.ICP = self.env["ir.config_parameter"].sudo()

    # ── Module collection ─────────────────────────────────────

    def test_collect_modules_returns_list(self):
        """_collect_modules must return a list of dicts with expected keys."""
        result = self.Collector._collect_modules()
        self.assertIsInstance(result, list)
        self.assertTrue(len(result) > 0, "Should have at least one installed module")

        module = result[0]
        expected_keys = {
            "name", "display_name", "state", "version",
            "author", "category", "license", "is_app",
            "auto_install", "website", "summary",
            "is_custom", "is_oca",
        }
        self.assertEqual(set(module.keys()), expected_keys)

    def test_collect_modules_only_installed(self):
        """Only installed / upgrading / removing modules are returned."""
        result = self.Collector._collect_modules()
        valid_states = {"installed", "to upgrade", "to remove"}
        for module in result:
            self.assertIn(module["state"], valid_states)

    def test_collect_modules_custom_flag(self):
        """Custom modules should have is_custom=True."""
        result = self.Collector._collect_modules()
        # 'base' is from Odoo SA — never custom
        base = [m for m in result if m["name"] == "base"]
        self.assertTrue(base, "base module should be present")
        self.assertFalse(base[0]["is_custom"])

    # ── Permission collection ─────────────────────────────────

    def test_collect_permissions_returns_list(self):
        result = self.Collector._collect_permissions()
        self.assertIsInstance(result, list)
        self.assertTrue(len(result) > 0)

        perm = result[0]
        expected_keys = {
            "name", "model", "group", "read", "write",
            "create", "delete", "is_public",
        }
        self.assertEqual(set(perm.keys()), expected_keys)

    # ── System info ───────────────────────────────────────────

    def test_collect_system_info_structure(self):
        result = self.Collector._collect_system_info()
        self.assertIsInstance(result, dict)
        for key in (
            "odoo_version", "odoo_version_info", "db_name",
            "active_users", "portal_users", "total_users",
            "company_count", "installed_langs", "multi_company",
        ):
            self.assertIn(key, result)
        self.assertIsInstance(result["installed_langs"], list)
        self.assertGreater(result["active_users"], 0)

    # ── Performance metrics ───────────────────────────────────

    def test_collect_performance_metrics(self):
        result = self.Collector._collect_performance_metrics()
        self.assertIsInstance(result, dict)
        self.assertIn("modules_installed", result)

    # ── Security risks ────────────────────────────────────────

    def test_collect_security_risks(self):
        result = self.Collector._collect_security_risks()
        self.assertIsInstance(result, list)

    # ── Custom module analysis ────────────────────────────────

    def test_analyse_custom_modules(self):
        modules = self.Collector._collect_modules()
        analysis = self.Collector._analyse_custom_modules(modules)
        self.assertIn("custom_count", analysis)
        self.assertIn("oca_count", analysis)
        self.assertIn("odoo_count", analysis)
        self.assertEqual(
            analysis["custom_count"] + analysis["oca_count"] + analysis["odoo_count"],
            analysis["total"],
        )

    # ── Deprecation warnings ──────────────────────────────────

    def test_collect_deprecation_warnings(self):
        modules = self.Collector._collect_modules()
        warnings = self.Collector._collect_deprecation_warnings(modules)
        self.assertIsInstance(warnings, list)

    def test_collect_recent_permission_changes_returns_list(self):
        changes = self.Collector._collect_recent_permission_changes()
        self.assertIsInstance(changes, list)
        if changes:
            self.assertIn("type", changes[0])

    def test_collect_external_integrations_returns_list(self):
        integrations = self.Collector._collect_external_integrations()
        self.assertIsInstance(integrations, list)
        if integrations:
            self.assertIn("insecure_http", integrations[0])

    def test_collect_dormant_privileged_accounts_returns_list(self):
        dormant = self.Collector._collect_dormant_privileged_accounts()
        self.assertIsInstance(dormant, list)

    def test_collect_backup_status_has_backup_size(self):
        status = self.Collector._collect_backup_status()
        self.assertIn("backup_size_mb", status)

    def test_collect_session_config_has_base_url(self):
        cfg = self.Collector._collect_session_config()
        self.assertIn("base_url", cfg)

    # ── Version helpers ───────────────────────────────────────

    def test_get_odoo_version(self):
        version = self.Collector._get_odoo_version()
        self.assertIsInstance(version, str)
        self.assertTrue(len(version) > 0)

    def test_get_connector_version(self):
        version = self.Collector._get_connector_version()
        self.assertIsInstance(version, str)

    # ── Sync disabled / no token ──────────────────────────────

    def test_collect_and_push_disabled(self):
        self.ICP.set_param("nonaguard.enabled", "False")
        self.Collector.collect_and_push()  # Should not raise

    def test_collect_and_push_no_token(self):
        self.ICP.set_param("nonaguard.enabled", "True")
        self.ICP.set_param("nonaguard.api_token", "")
        self.Collector.collect_and_push()  # Should not raise

    # ── Successful sync ───────────────────────────────────────

    @patch("odoo.addons.nonaguard_connector.models.nonaguard_collector.requests")
    def test_collect_and_push_success(self, mock_requests):
        self.ICP.set_param("nonaguard.enabled", "True")
        self.ICP.set_param("nonaguard.api_token", "test-token-123")
        self.ICP.set_param("nonaguard.instance_id", "")

        mock_resp = MagicMock()
        mock_resp.json.return_value = {
            "instance_id": "new-instance-id",
            "pulse_score": 85.5,
            "recommendations": ["Upgrade base module"],
        }
        mock_resp.raise_for_status = MagicMock()
        mock_requests.post.return_value = mock_resp
        mock_requests.RequestException = Exception

        self.Collector.collect_and_push()

        mock_requests.post.assert_called_once()
        call_args = mock_requests.post.call_args
        self.assertEqual(
            call_args[1]["headers"]["Authorization"],
            "Bearer test-token-123",
        )

        saved_id = self.ICP.get_param("nonaguard.instance_id")
        self.assertEqual(saved_id, "new-instance-id")

    # ── HTTP error handling ───────────────────────────────────

    @patch("odoo.addons.nonaguard_connector.models.nonaguard_collector.requests")
    def test_collect_and_push_http_error(self, mock_requests):
        self.ICP.set_param("nonaguard.enabled", "True")
        self.ICP.set_param("nonaguard.api_token", "test-token-123")

        import requests as real_requests
        mock_requests.post.side_effect = real_requests.RequestException("Connection error")
        mock_requests.RequestException = real_requests.RequestException

        self.Collector.collect_and_push()  # Should not raise

        # Should have recorded an error scan
        scan = self.env["nonaguard.scan"].sudo().search([], limit=1, order="id desc")
        self.assertTrue(scan.exists())
        self.assertEqual(scan.status, "error")

    # ── Heartbeat ─────────────────────────────────────────────

    @patch("odoo.addons.nonaguard_connector.models.nonaguard_collector.requests")
    def test_send_heartbeat_success(self, mock_requests):
        self.ICP.set_param("nonaguard.enabled", "True")
        self.ICP.set_param("nonaguard.api_token", "test-token-123")
        self.ICP.set_param("nonaguard.instance_id", "test-instance")

        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_requests.post.return_value = mock_resp
        mock_requests.RequestException = Exception

        self.Collector.send_heartbeat()
        mock_requests.post.assert_called_once()

    def test_send_heartbeat_disabled(self):
        self.ICP.set_param("nonaguard.enabled", "False")
        self.Collector.send_heartbeat()

    # ── Scan recording ────────────────────────────────────────

    def test_record_scan_creates_record(self):
        self.Collector._record_scan(
            status="success",
            pulse_score=92.0,
            modules_count=50,
            users_count=10,
            custom_modules_count=5,
            warnings_count=2,
            duration=3.5,
            summary="All good.",
        )
        scan = self.env["nonaguard.scan"].sudo().search([], limit=1, order="id desc")
        self.assertTrue(scan.exists())
        self.assertEqual(scan.status, "success")
        self.assertEqual(scan.pulse_score, 92.0)
        self.assertEqual(scan.custom_modules_count, 5)
        self.assertEqual(scan.duration, 3.5)

    def test_record_scan_error(self):
        self.Collector._record_scan(
            status="error",
            error_message="Connection refused",
        )
        scan = self.env["nonaguard.scan"].sudo().search([], limit=1, order="id desc")
        self.assertEqual(scan.status, "error")
        self.assertEqual(scan.error_message, "Connection refused")

    # ── Log recording ─────────────────────────────────────────

    def test_log_activity(self):
        self.Collector._log_activity("info", "sync", "Test log entry")
        log = self.env["nonaguard.log"].sudo().search([], limit=1, order="id desc")
        self.assertTrue(log.exists())
        self.assertEqual(log.level, "info")
        self.assertEqual(log.category, "sync")

    # ── Diagnostics ───────────────────────────────────────────

    @patch("odoo.addons.nonaguard_connector.models.nonaguard_collector.requests")
    def test_run_diagnostics(self, mock_requests):
        mock_requests.get.return_value = MagicMock(status_code=200)
        result = self.Collector.run_diagnostics()
        self.assertIn("checks", result)
        self.assertIn("duration", result)
        self.assertTrue(len(result["checks"]) >= 5)

    # ── Connection test ───────────────────────────────────────

    @patch("odoo.addons.nonaguard_connector.models.nonaguard_collector.requests")
    def test_test_connection_success(self, mock_requests):
        self.ICP.set_param("nonaguard.api_token", "test-token")
        mock_resp = MagicMock()
        mock_resp.json.return_value = {"message": "OK"}
        mock_resp.raise_for_status = MagicMock()
        mock_requests.get.return_value = mock_resp
        mock_requests.RequestException = Exception

        result = self.Collector.test_connection()
        self.assertEqual(result["status"], "ok")

    def test_test_connection_no_token(self):
        self.ICP.set_param("nonaguard.api_token", "")
        result = self.Collector.test_connection()
        self.assertEqual(result["status"], "error")
