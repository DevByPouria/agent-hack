import unittest
from unittest.mock import patch

from core import context_detector, oracle_engine, payload_engine


BLOCKED = "blocked: host not allowed: google.com"


class OracleBlockedReportingTests(unittest.TestCase):
    def test_confirm_sqli_stops_after_first_blocked_oracle(self):
        with patch.object(oracle_engine, "send_request", return_value=(None, 0.0, BLOCKED)) as send:
            result = oracle_engine.confirm_sqli("http://google.com/x?q=test", "q")
        self.assertFalse(result["confirmed"])
        self.assertEqual(result["oracle"], "blocked")
        self.assertEqual(result["evidence"], BLOCKED)
        send.assert_called_once()

    def test_boolean_oracle_stops_if_true_probe_is_blocked(self):
        with patch.object(oracle_engine, "send_request", return_value=(None, 0.0, BLOCKED)) as send:
            result = oracle_engine.oracle_boolean("http://google.com/", "q", "1' AND 1=1", "1' AND 1=2")
        self.assertEqual(result["evidence"], BLOCKED)
        send.assert_called_once()

    def test_context_detector_propagates_blocked_evidence(self):
        with patch.object(context_detector, "send_request", return_value=(None, 0.0, BLOCKED)) as send:
            result = context_detector.detect_param_context("http://google.com/x?q=test", "q")
        self.assertEqual(result["context"], "unknown")
        self.assertEqual(result["evidence"], BLOCKED)
        send.assert_called_once()

    def test_payload_engine_reports_blocked_without_payload_attempts(self):
        with patch.object(payload_engine, "detect_param_context", return_value={
            "param": "q", "context": "unknown", "confidence": 0.0, "evidence": BLOCKED
        }) as detect, patch.object(payload_engine, "confirm_payload") as confirm:
            result = payload_engine.analyze_and_confirm("http://google.com/x?q=test", "q")
        self.assertFalse(result["confirmed"])
        self.assertEqual(result["oracle"], "blocked")
        self.assertEqual(result["evidence"], BLOCKED)
        self.assertEqual(result["tried"], 0)
        confirm.assert_not_called()


if __name__ == "__main__":
    unittest.main()
