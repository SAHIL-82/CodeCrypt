"""
auth.py — Sample authentication module for QuantumSafeScan demo.

This file intentionally uses real cryptographic API calls so the scanner
can detect them with HIGH confidence via AST analysis.
"""

# --- Genuine API usage (AST-detectable, high confidence) ---

import hashlib
import hmac
import os

from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.hazmat.primitives import hashes


def generate_rsa_keypair():
    """Generate an RSA-2048 key pair for user authentication tokens."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    return private_key


def sign_auth_token(data, private_key):
    """Sign an authentication token using ECDSA with SECP256R1."""
    signing_key = ec.generate_private_key(ec.SECP256R1())
    signature = signing_key.sign(data, ec.ECDSA(hashes.SHA256()))
    return signature


def hash_password(password, salt=None):
    """Hash a password using SHA-256. (Demo only — use bcrypt in production.)"""
    if salt is None:
        salt = os.urandom(16)
    digest = hashlib.sha256(salt + password.encode()).hexdigest()
    return digest, salt


def verify_hmac_token(key, message, expected_mac):
    """Verify an HMAC-SHA256 authentication token."""
    computed = hmac.new(key, message, hashlib.sha256).hexdigest()
    return hmac.compare_digest(computed, expected_mac)


# --- Legacy code with MD5 (known insecure, should trigger HIGH) ---

def legacy_checksum(data):
    """Legacy function that uses MD5 for checksums. DO NOT use for security."""
    return hashlib.md5(data.encode()).hexdigest()
