"""
crypto_utils.py — Sample cryptographic utility module.

Contains both genuine API usage and keyword-only mentions to demonstrate
different confidence levels in detection.
"""

import hashlib
import os

# --- Genuine API usage (high confidence) ---

from cryptography.fernet import Fernet


def encrypt_data(plaintext):
    """Encrypt data using Fernet (AES-256 under the hood)."""
    key = Fernet.generate_key()
    f = Fernet(key)
    return f.encrypt(plaintext.encode()), key


def compute_sha512_hash(data):
    """Compute SHA-512 hash of data."""
    return hashlib.sha512(data.encode()).hexdigest()


def derive_key_pbkdf2(password, salt=None, iterations=100000):
    """Derive a key using PBKDF2-HMAC-SHA256."""
    if salt is None:
        salt = os.urandom(16)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return key, salt


# --- Keyword-only mentions (low confidence) ---
# These are in comments/strings and should be detected with lower confidence.

# NOTE: We considered using 3DES here but decided against it.
# The team discussed migrating from DES to AES-256 last quarter.

SUPPORTED_ALGORITHMS = [
    "AES-256",    # Currently used for data-at-rest encryption
    "AES-128",    # Used in legacy module, consider upgrading
    "RSA-4096",   # Used for certificate signing
]

# TODO: Evaluate Argon2 as a replacement for PBKDF2 in the next sprint.
# See also: bcrypt and scrypt are alternatives for password hashing.
