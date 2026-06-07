# -*- coding: utf-8 -*-
# Part of NonaGuard. See LICENSE file for full copyright and licensing details.

import hashlib
import hmac
import json

from odoo.tests.common import HttpCase


class TestNonaGuardWebhook(HttpCase):
    """Test cases for the NonaGuard webhook controller."""

    def setUp(self):
        super().setUp()
        self.ICP = self.env["ir.config_parameter"].sudo()
        self.ICP.set_param("nonaguard.api_token", "test-webhook-secret")
        self.ICP.set_param("nonaguard.enabled", "True")
        self.webhook_url = "/nonaguard/webhook"

    def _compute_signature(self, data, token="test-webhook-secret"):
        """Compute HMAC-SHA256 signature for webhook payload."""
        return hmac.new(
            token.encode("utf-8"),
            json.dumps(data, sort_keys=True).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def test_webhook_valid_signature_ping(self):
        data = {"action": "ping"}
        signature = self._compute_signature(data)
        response = self.url_open(
            self.webhook_url,
            data=json.dumps({"jsonrpc": "2.0", "params": data}),
            headers={
                "Content-Type": "application/json",
                "X-NonaGuard-Signature": signature,
            },
        )
        self.assertEqual(response.status_code, 200)

    def test_webhook_invalid_signature(self):
        data = {"action": "ping"}
        response = self.url_open(
            self.webhook_url,
            data=json.dumps({"jsonrpc": "2.0", "params": data}),
            headers={
                "Content-Type": "application/json",
                "X-NonaGuard-Signature": "invalid-signature",
            },
        )
        self.assertEqual(response.status_code, 200)
        result = response.json()
        if "result" in result:
            self.assertEqual(result["result"].get("error"), "Invalid signature")

    def test_webhook_missing_signature(self):
        data = {"action": "ping"}
        response = self.url_open(
            self.webhook_url,
            data=json.dumps({"jsonrpc": "2.0", "params": data}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(response.status_code, 200)
        result = response.json()
        if "result" in result:
            self.assertEqual(result["result"].get("error"), "Invalid signature")

    def test_webhook_unknown_action(self):
        data = {"action": "unknown_command"}
        signature = self._compute_signature(data)
        response = self.url_open(
            self.webhook_url,
            data=json.dumps({"jsonrpc": "2.0", "params": data}),
            headers={
                "Content-Type": "application/json",
                "X-NonaGuard-Signature": signature,
            },
        )
        self.assertEqual(response.status_code, 200)
        result = response.json()
        if "result" in result:
            self.assertEqual(result["result"].get("status"), "unknown_action")

    def test_webhook_no_token_configured(self):
        self.ICP.set_param("nonaguard.api_token", "")
        data = {"action": "ping"}
        response = self.url_open(
            self.webhook_url,
            data=json.dumps({"jsonrpc": "2.0", "params": data}),
            headers={
                "Content-Type": "application/json",
                "X-NonaGuard-Signature": "any",
            },
        )
        self.assertEqual(response.status_code, 200)
        result = response.json()
        if "result" in result:
            self.assertEqual(result["result"].get("error"), "Module not configured")

    def test_webhook_get_status(self):
        data = {"action": "get_status"}
        signature = self._compute_signature(data)
        response = self.url_open(
            self.webhook_url,
            data=json.dumps({"jsonrpc": "2.0", "params": data}),
            headers={
                "Content-Type": "application/json",
                "X-NonaGuard-Signature": signature,
            },
        )
        self.assertEqual(response.status_code, 200)
        result = response.json()
        if "result" in result:
            self.assertIn("status", result["result"])
