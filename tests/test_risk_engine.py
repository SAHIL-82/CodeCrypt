"""
test_risk_engine.py — Tests for the rule-based quantum risk engine.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from analysis.risk_engine import analyze_risk


def _make_asset(algo, category="", matched_text=""):
    return {
        "algorithm": algo,
        "category": category,
        "matched_text": matched_text,
    }


class TestHighRisk:
    def test_rsa(self):
        result = analyze_risk(_make_asset("RSA", "Asymmetric Encryption"))
        assert result["risk_level"] == "HIGH"
        assert "Shor" in result["risk_reason"]

    def test_rsa_2048(self):
        result = analyze_risk(_make_asset("RSA-2048", "Asymmetric Encryption"))
        assert result["risk_level"] == "HIGH"

    def test_ecdsa(self):
        result = analyze_risk(_make_asset("ECDSA", "Digital Signature"))
        assert result["risk_level"] == "HIGH"

    def test_ecdh(self):
        result = analyze_risk(_make_asset("ECDH", "Key Exchange"))
        assert result["risk_level"] == "HIGH"

    def test_dh(self):
        result = analyze_risk(_make_asset("DH", "Key Exchange"))
        assert result["risk_level"] == "HIGH"

    def test_ed25519(self):
        result = analyze_risk(_make_asset("Ed25519", "Digital Signature"))
        assert result["risk_level"] == "HIGH"

    def test_des(self):
        result = analyze_risk(_make_asset("DES", "Symmetric Encryption"))
        assert result["risk_level"] == "HIGH"

    def test_3des(self):
        result = analyze_risk(_make_asset("3DES", "Symmetric Encryption"))
        assert result["risk_level"] == "HIGH"

    def test_sha1(self):
        result = analyze_risk(_make_asset("SHA-1", "Hash"))
        assert result["risk_level"] == "HIGH"

    def test_md5(self):
        result = analyze_risk(_make_asset("MD5", "Hash"))
        assert result["risk_level"] == "HIGH"

    def test_sslv3(self):
        result = analyze_risk(_make_asset("SSLv3", "Protocol"))
        assert result["risk_level"] == "HIGH"


class TestLowRisk:
    def test_aes128(self):
        result = analyze_risk(_make_asset("AES-128", "Symmetric Encryption"))
        assert result["risk_level"] == "LOW"

    def test_aes256(self):
        result = analyze_risk(_make_asset("AES-256", "Symmetric Encryption"))
        assert result["risk_level"] == "LOW"

    def test_aes_generic(self):
        result = analyze_risk(_make_asset("AES", "Symmetric Encryption"))
        assert result["risk_level"] == "LOW"

    def test_sha256(self):
        result = analyze_risk(_make_asset("SHA-256", "Hash"))
        assert result["risk_level"] == "LOW"

    def test_sha512(self):
        result = analyze_risk(_make_asset("SHA-512", "Hash"))
        assert result["risk_level"] == "LOW"


class TestReviewRisk:
    def test_tls_generic(self):
        result = analyze_risk(_make_asset("TLS", "Protocol"))
        assert result["risk_level"] == "REVIEW"

    def test_hmac_unknown_hash(self):
        result = analyze_risk(_make_asset("HMAC", "MAC", matched_text="hmac.new(key, msg)"))
        assert result["risk_level"] == "REVIEW"

    def test_hmac_sha256(self):
        result = analyze_risk(_make_asset("HMAC", "MAC", matched_text="hmac sha256"))
        assert result["risk_level"] == "LOW"

    def test_hmac_md5(self):
        result = analyze_risk(_make_asset("HMAC", "MAC", matched_text="hmac md5"))
        assert result["risk_level"] == "HIGH"

    def test_pbkdf2(self):
        result = analyze_risk(_make_asset("PBKDF2", "KDF"))
        assert result["risk_level"] == "REVIEW"

    def test_bcrypt(self):
        result = analyze_risk(_make_asset("bcrypt", "KDF"))
        assert result["risk_level"] == "REVIEW"

    def test_unknown_algo(self):
        result = analyze_risk(_make_asset("CHACHA20", "Symmetric Encryption"))
        assert result["risk_level"] == "REVIEW"
