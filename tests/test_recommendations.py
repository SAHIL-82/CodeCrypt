"""
test_recommendations.py — Tests for the PQC recommendation engine.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from analysis.recommendation_engine import get_recommendation


def _make_asset(algo, category, usage=None, usage_known=False, risk_level="HIGH"):
    return {
        "algorithm": algo,
        "category": category,
        "usage": usage,
        "usage_known": usage_known,
        "risk_level": risk_level,
    }


class TestPQCRecommendations:
    def test_rsa_encryption(self):
        rec = get_recommendation(_make_asset("RSA-2048", "Asymmetric Encryption",
                                              usage="encryption", usage_known=True))
        assert "ML-KEM" in rec["recommended"]
        assert "FIPS 203" in rec["standard"]
        assert "KEM" in rec["migration_note"]

    def test_rsa_signing(self):
        rec = get_recommendation(_make_asset("RSA", "Asymmetric Encryption",
                                              usage="signing", usage_known=True))
        assert "ML-DSA" in rec["recommended"]
        assert "FIPS 204" in rec["standard"]

    def test_rsa_unknown_usage(self):
        rec = get_recommendation(_make_asset("RSA", "Asymmetric Encryption",
                                              usage=None, usage_known=False))
        assert "manual review" in rec["recommended"].lower() or \
               "manual review" in rec["migration_note"].lower()

    def test_ecdsa_signing(self):
        rec = get_recommendation(_make_asset("ECDSA", "Digital Signature",
                                              usage="signing", usage_known=True))
        assert "ML-DSA" in rec["recommended"]
        assert "SLH-DSA" in rec["migration_note"]

    def test_ecdh_key_exchange(self):
        rec = get_recommendation(_make_asset("ECDH", "Key Exchange",
                                              usage="key_exchange", usage_known=True))
        assert "ML-KEM" in rec["recommended"]

    def test_des_replacement(self):
        rec = get_recommendation(_make_asset("DES", "Symmetric Encryption",
                                              usage="encryption", usage_known=True))
        assert "AES-256" in rec["recommended"]

    def test_md5_replacement(self):
        rec = get_recommendation(_make_asset("MD5", "Hash",
                                              usage="hashing", usage_known=True))
        assert "SHA-256" in rec["recommended"] or "SHA-3" in rec["recommended"]

    def test_low_risk_no_action(self):
        rec = get_recommendation(_make_asset("AES-256", "Symmetric Encryption",
                                              usage="encryption", usage_known=True,
                                              risk_level="LOW"))
        assert "no immediate action" in rec["recommended"].lower()

    def test_review_manual(self):
        rec = get_recommendation(_make_asset("TLS", "Protocol",
                                              usage=None, usage_known=False,
                                              risk_level="REVIEW"))
        assert "manual review" in rec["recommended"].lower()

    def test_report_generation(self):
        """Test that reports can be generated from scan results."""
        from reports.report_generator import generate_json_report, generate_csv_report
        import tempfile

        scan_result = {
            "project_name": "test",
            "scan_timestamp": "2026-09-15T00:00:00",
            "files_scanned": 1,
            "assets": [{
                "file": "test.py", "line": 1, "algorithm": "RSA",
                "key_size": 2048, "category": "Asymmetric Encryption",
                "usage": "encryption", "usage_known": True,
                "confidence": "high", "detection_method": "ast",
                "risk_level": "HIGH", "risk_reason": "Shor's algorithm",
                "recommendation": "Use ML-KEM", "pqc_standard": "FIPS 203",
            }],
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = generate_json_report(scan_result, tmpdir)
            assert os.path.exists(json_path)
            assert json_path.endswith(".json")

            csv_path = generate_csv_report(scan_result, tmpdir)
            assert os.path.exists(csv_path)
            assert csv_path.endswith(".csv")
