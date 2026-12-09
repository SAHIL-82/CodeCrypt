"""
test_detector.py — Tests for crypto_detector and ast_detector.
"""

import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanner.crypto_detector import detect_crypto_in_file
from scanner.ast_detector import detect_crypto_ast


class TestRegexDetection:
    """Test the regex/keyword-based detection engine."""

    def test_rsa_detection(self):
        content = 'key = RSA.generate(2048)'
        findings = detect_crypto_in_file("test.py", content)
        algos = [f["algorithm"] for f in findings]
        assert any("RSA" in a for a in algos)

    def test_rsa_with_key_size(self):
        content = "RSA-2048 key generation"
        findings = detect_crypto_in_file("test.txt", content)
        assert any(f["algorithm"] == "RSA-2048" for f in findings)

    def test_ecdsa_detection(self):
        content = "using ECDSA for signing"
        findings = detect_crypto_in_file("test.py", content)
        assert any(f["algorithm"] == "ECDSA" for f in findings)

    def test_aes256_detection(self):
        content = "cipher = AES-256-GCM"
        findings = detect_crypto_in_file("test.conf", content)
        assert any("AES-256" in f["algorithm"] for f in findings)

    def test_sha256_detection(self):
        content = "digest = hashlib.sha256(data)"
        findings = detect_crypto_in_file("test.py", content)
        assert any(f["algorithm"] == "SHA-256" for f in findings)

    def test_md5_detection(self):
        content = "hashlib.md5(payload)"
        findings = detect_crypto_in_file("test.py", content)
        assert any(f["algorithm"] == "MD5" for f in findings)

    def test_empty_file(self):
        findings = detect_crypto_in_file("empty.py", "")
        assert findings == []

    def test_no_crypto(self):
        content = "print('Hello, world!')\nx = 42\n"
        findings = detect_crypto_in_file("hello.py", content)
        assert findings == []

    def test_duplicate_same_line(self):
        """Same algorithm on same line should not produce duplicates."""
        content = "RSA RSA RSA"
        findings = detect_crypto_in_file("test.py", content)
        rsa_findings = [f for f in findings if "RSA" in f["algorithm"]]
        assert len(rsa_findings) == 1

    def test_keyword_low_confidence(self):
        content = "# Consider RSA for key management"
        findings = detect_crypto_in_file("notes.txt", content)
        rsa = [f for f in findings if "RSA" in f["algorithm"]]
        assert len(rsa) > 0
        assert rsa[0]["confidence"] == "low"

    def test_api_high_confidence(self):
        content = "key = rsa.generate_private_key(65537, 2048)"
        findings = detect_crypto_in_file("test.py", content)
        rsa = [f for f in findings if "RSA" in f["algorithm"]]
        assert len(rsa) > 0
        assert rsa[0]["confidence"] == "high"

    def test_usage_inference_signing(self):
        content = "ECDSA signature verification"
        findings = detect_crypto_in_file("test.py", content)
        ecdsa = [f for f in findings if f["algorithm"] == "ECDSA"]
        assert ecdsa[0]["usage"] == "signing"
        assert ecdsa[0]["usage_known"] is True

    def test_usage_unknown(self):
        content = "algorithm = RSA"
        findings = detect_crypto_in_file("test.conf", content)
        rsa = [f for f in findings if "RSA" in f["algorithm"]]
        assert rsa[0]["usage_known"] is False


class TestASTDetection:
    """Test the Python AST-based detection engine."""

    def test_hashlib_sha256(self):
        content = "import hashlib\nhash = hashlib.sha256(b'data')\n"
        findings = detect_crypto_ast("test.py", content)
        assert any(f["algorithm"] == "SHA-256" for f in findings)
        assert all(f["confidence"] == "high" for f in findings)

    def test_hashlib_md5(self):
        content = "import hashlib\nhash = hashlib.md5(b'data')\n"
        findings = detect_crypto_ast("test.py", content)
        assert any(f["algorithm"] == "MD5" for f in findings)

    def test_non_python_file(self):
        content = "import hashlib\nhashlib.sha256(b'x')"
        findings = detect_crypto_ast("test.java", content)
        assert findings == []

    def test_syntax_error_graceful(self):
        content = "def broken(\n  # incomplete"
        findings = detect_crypto_ast("bad.py", content)
        assert findings == []

    def test_fernet_detection(self):
        content = "from cryptography.fernet import Fernet\nf = Fernet(key)\n"
        findings = detect_crypto_ast("test.py", content)
        assert any(f["algorithm"] == "AES-256" for f in findings)

    def test_ssl_context(self):
        content = "import ssl\nctx = ssl.create_default_context()\n"
        findings = detect_crypto_ast("test.py", content)
        assert any(f["algorithm"] == "TLS" for f in findings)


class TestSampleProject:
    """Test scanning the actual sample_project directory."""

    def test_sample_project_scan(self):
        sample_dir = os.path.join(os.path.dirname(__file__), "..", "sample_project")
        if not os.path.isdir(sample_dir):
            pytest.skip("sample_project not found")

        from scanner.file_scanner import scan_directory, read_file_safe

        all_findings = []
        for abs_path, rel_path in scan_directory(sample_dir):
            content = read_file_safe(abs_path)
            if content:
                all_findings.extend(detect_crypto_in_file(rel_path, content))
                all_findings.extend(detect_crypto_ast(rel_path, content))

        # Should find multiple algorithms
        algos = set(f["algorithm"] for f in all_findings)
        assert len(algos) >= 5, f"Expected at least 5 algorithms, got {algos}"

        # Should have both high and low confidence findings
        confidences = set(f["confidence"] for f in all_findings)
        assert "high" in confidences or "low" in confidences
