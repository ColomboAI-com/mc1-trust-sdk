import io
import json
import unittest
from unittest.mock import patch

from mc1.readiness import TEMPLATE, assess
from mc1.trust import AuthorizationDenied, TrustClient, TrustError


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return io.BytesIO(json.dumps(self.payload).encode())

    def __exit__(self, *_):
        return False


class TrustClientTests(unittest.TestCase):
    def test_explicit_active_authorization(self):
        with patch("mc1.trust.urlopen", return_value=FakeResponse({"authorized": True, "aats_status": "ACTIVE"})) as call:
            client = TrustClient("http://localhost:8000", "test")
            client.verify(agent_id="a", action="read", resource="r")
            sent = json.loads(call.call_args.args[0].data)
            self.assertEqual(sent, {"agent_id": "a", "action": "read", "resource": "r", "policy": "enterprise"})

    def test_denies_ambiguous_and_inactive(self):
        for response in ({"authorized": True}, {"authorized": True, "aats_status": "SUSPENDED"}, {"aats_status": "ACTIVE"}):
            with self.subTest(response=response), patch("mc1.trust.urlopen", return_value=FakeResponse(response)):
                with self.assertRaises(AuthorizationDenied):
                    TrustClient("https://trust.example", "test").verify(agent_id="a", action="read", resource="r")

    def test_fails_closed_on_transport_error(self):
        with patch("mc1.trust.urlopen", side_effect=TimeoutError):
            with self.assertRaises(TrustError):
                TrustClient("https://trust.example", "test").verify(agent_id="a", action="read", resource="r")

    def test_requires_https_except_loopback(self):
        with self.assertRaises(ValueError):
            TrustClient("http://trust.example", "test")

    def test_manifest_failure_and_recommendations(self):
        manifest = json.loads(json.dumps(TEMPLATE))
        manifest["permissions"]["unrestricted_shell"] = True
        manifest["tools"].append({"id": "unknown-mcp", "verified": False})
        report = assess(manifest)
        self.assertFalse(report["passed"])
        self.assertEqual(report["score"], 82)
        self.assertEqual(len([c for c in report["checks"] if not c["passed"]]), 2)


if __name__ == "__main__":
    unittest.main()
