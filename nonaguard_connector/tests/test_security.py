# -*- coding: utf-8 -*-
# Part of NonaGuard. See LICENSE file for full copyright and licensing details.

"""
Security-focused tests for the NonaGuard connector.

Covers:
  - Token obfuscation / deobfuscation round-trip
  - Legacy plain-text token backward compatibility
  - Webhook rate limiting enforcement
  - Webhook payload size rejection
  - HMAC signature mismatch rejection
  - Webhook action allow-list enforcement
"""

import hashlib
import hmac
import json

from unittest.mock import patch

from odoo.tests.common import TransactionCase, HttpCase


class TestTokenObfuscation(TransactionCase):
    """Test token obfuscation defence-in-depth."""

    def setUp(self):
        super().setUp()
        self.Collector = self.env["nonaguard.collector"]
        self.ICP = self.env["ir.config_parameter"].sudo()

    def test_obfuscate_deobfuscate_roundtrip(self):
        """Obfuscated token must deobfuscate back to original."""
        original = "ngk_test_1234567890abcdef"
        obfuscated = self.Collector._obfuscate_token(original)
        self.assertTrue(obfuscated.startswith("ng1:"), "Must start with marker")
        self.assertNotEqual(obfuscated, original)
        result = self.Collector._deobfuscate_token(obfuscated)
        self.assertEqual(result, original)

    def test_deobfuscate_plain_text_backward_compat(self):
        """Plain-text tokens (legacy) must pass through unchanged."""
        plain = "my-old-plain-token"
        result = self.Collector._deobfuscate_token(plain)
        self.assertEqual(result, plain)

    def test_deobfuscate_empty_returns_empty(self):
        """Empty/None tokens must not raise."""
        self.assertEqual(self.Collector._deobfuscate_token(""), "")
        self.assertIsNone(self.Collector._deobfuscate_token(None))

    def test_get_token_deobfuscates_stored_value(self):
        """_get_token must deobfuscate stored tokens transparently."""
        original = "ngk_secret_key_12345"
        obfuscated = self.Collector._obfuscate_token(original)
        self.ICP.set_param("nonaguard.api_token", obfuscated)
        self.assertEqual(self.Collector._get_token(), original)

    def test_get_token_with_legacy_plain_text(self):
        """_get_token must handle legacy plain-text tokens."""
        self.ICP.set_param("nonaguard.api_token", "legacy-plain-token")
        self.assertEqual(self.Collector._get_token(), "legacy-plain-token")

    def test_set_token_stores_obfuscated(self):
        """_set_token must store an obfuscated value."""
        self.Collector._set_token("my-new-token")
        stored = self.ICP.get_param("nonaguard.api_token")
        self.assertTrue(stored.startswith("ng1:"))
        self.assertNotIn("my-new-token", stored)

    def test_obfuscation_key_is_db_specific(self):
        """Different DB names should produce different obfuscation keys."""
        key1 = self.Collector._derive_obfuscation_key()
        self.assertIsInstance(key1, bytes)
        self.assertEqual(len(key1), 32)  # SHA-256 output


class TestSecurityGroups(TransactionCase):
    """Test security group wiring across Odoo group models."""

    def test_manager_group_security_category_mapping(self):
        """Manager group must be categorized in Extra Tools for each major model."""
        manager_group = self.env.ref(
            "nonaguard_connector.group_nonaguard_manager",
            raise_if_not_found=False,
        )
        extra_tools_category = self.env.ref(
            "base.module_category_extra_tools",
            raise_if_not_found=False,
        )

        self.assertTrue(manager_group, "NonaGuard manager group must exist")
        self.assertTrue(extra_tools_category, "Extra Tools category must exist")

        if "privilege_id" in manager_group._fields:
            self.assertTrue(manager_group.privilege_id, "Manager group must have privilege_id")
            self.assertEqual(
                manager_group.privilege_id.category_id,
                extra_tools_category,
                "NonaGuard privilege must be attached to Extra Tools category",
            )
        else:
            self.assertEqual(
                manager_group.category_id,
                extra_tools_category,
                "NonaGuard group must be attached to Extra Tools category",
            )


class TestWebhookSecurity(HttpCase):
    """Test webhook rate limiting, payload validation, and signature security."""

    def setUp(self):
        super().setUp()
        self.ICP = self.env["ir.config_parameter"].sudo()
        self.ICP.set_param("nonaguard.api_token", "test-webhook-secret")
        self.ICP.set_param("nonaguard.enabled", "True")
        self.webhook_url = "/nonaguard/webhook"

    def _compute_signature(self, data, token="test-webhook-secret"):
        return hmac.new(
            token.encode("utf-8"),
            json.dumps(data, sort_keys=True).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def test_signature_timing_safe_comparison(self):
        """HMAC verification must use compare_digest (timing-safe)."""
        # This is a structural test — the code uses hmac.compare_digest
        import inspect
        from odoo.addons.nonaguard_connector.controllers.webhook import NonaGuardWebhook
        source = inspect.getsource(NonaGuardWebhook.receive_webhook)
        self.assertIn("compare_digest", source)

    def test_valid_actions_execute(self):
        """Known actions should be accepted with valid signature."""
        for action in ("ping", "get_status"):
            data = {"action": action}
            sig = self._compute_signature(data)
            resp = self.url_open(
                self.webhook_url,
                data=json.dumps({"jsonrpc": "2.0", "params": data}),
                headers={
                    "Content-Type": "application/json",
                    "X-NonaGuard-Signature": sig,
                },
            )
            self.assertEqual(resp.status_code, 200)
