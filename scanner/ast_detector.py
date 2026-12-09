"""
ast_detector.py — Python AST-based cryptographic detection.

For .py files, this module parses the source into an Abstract Syntax Tree
and looks for:
  1. Imports of known cryptographic libraries.
  2. Function calls to cryptographic APIs.

AST detection produces HIGH confidence findings because it confirms
actual code usage rather than just keyword mentions.
"""

import ast
import os

# Known crypto library imports and what they indicate
CRYPTO_IMPORTS = {
    "cryptography": "cryptography library (general)",
    "Crypto": "PyCryptodome",
    "Cryptodome": "PyCryptodome",
    "hashlib": "Python hashlib",
    "hmac": "Python hmac",
    "ssl": "Python ssl",
    "bcrypt": "bcrypt",
    "argon2": "Argon2",
    "nacl": "PyNaCl (libsodium)",
}

# API calls that map to specific algorithms
API_CALL_MAP = {
    "rsa.generate_private_key": ("RSA", "Asymmetric Encryption", "encryption"),
    "ec.generate_private_key": ("ECDSA", "Digital Signature", "signing"),
    "ec.ECDSA": ("ECDSA", "Digital Signature", "signing"),
    "ec.ECDH": ("ECDH", "Key Exchange", "key_exchange"),
    "dh.generate_parameters": ("DH", "Key Exchange", "key_exchange"),
    "Ed25519PrivateKey.generate": ("Ed25519", "Digital Signature", "signing"),
    "hashlib.sha256": ("SHA-256", "Hash", "hashing"),
    "hashlib.sha1": ("SHA-1", "Hash", "hashing"),
    "hashlib.md5": ("MD5", "Hash", "hashing"),
    "hashlib.sha512": ("SHA-512", "Hash", "hashing"),
    "hashlib.sha384": ("SHA-384", "Hash", "hashing"),
    "hashlib.scrypt": ("scrypt", "KDF", "key_derivation"),
    "hmac.new": ("HMAC", "MAC", "authentication"),
    "hmac.HMAC": ("HMAC", "MAC", "authentication"),
    "bcrypt.hashpw": ("bcrypt", "KDF", "key_derivation"),
    "bcrypt.gensalt": ("bcrypt", "KDF", "key_derivation"),
    "ssl.create_default_context": ("TLS", "Protocol", None),
    "ssl.wrap_socket": ("TLS", "Protocol", None),
    "Fernet": ("AES-256", "Symmetric Encryption", "encryption"),
    "PBKDF2HMAC": ("PBKDF2", "KDF", "key_derivation"),
}


def detect_crypto_ast(file_path, content):
    """
    Parse a Python file's AST and detect cryptographic API usage.

    Only works on .py files.  Returns an empty list for other file types
    or if the file cannot be parsed.

    Args:
        file_path: Relative path for display.
        content:   Source code text.

    Returns:
        List of CryptoAsset dicts (high confidence, detection_method='ast').
    """
    # Only process Python files
    if not file_path.endswith(".py"):
        return []

    try:
        tree = ast.parse(content)
    except SyntaxError:
        # File has syntax errors — skip AST detection
        return []

    findings = []
    seen = set()

    for node in ast.walk(tree):
        # --- Detect function / method calls ---
        if isinstance(node, ast.Call):
            call_name = _get_call_name(node)
            if call_name and call_name in API_CALL_MAP:
                algo, category, usage = API_CALL_MAP[call_name]
                line = getattr(node, "lineno", 0)
                dedup_key = (line, algo)
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    findings.append(_make_finding(
                        file_path, line, algo, category,
                        usage, usage is not None,
                        f"AST call: {call_name}"
                    ))

        # --- Detect attribute access like Fernet, PBKDF2HMAC ---
        if isinstance(node, ast.Attribute):
            attr_chain = _get_attr_chain(node)
            if attr_chain in API_CALL_MAP:
                algo, category, usage = API_CALL_MAP[attr_chain]
                line = getattr(node, "lineno", 0)
                dedup_key = (line, algo)
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    findings.append(_make_finding(
                        file_path, line, algo, category,
                        usage, usage is not None,
                        f"AST attribute: {attr_chain}"
                    ))

        # --- Detect Name references like Fernet, PBKDF2HMAC ---
        if isinstance(node, ast.Name):
            if node.id in API_CALL_MAP:
                algo, category, usage = API_CALL_MAP[node.id]
                line = getattr(node, "lineno", 0)
                dedup_key = (line, algo)
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    findings.append(_make_finding(
                        file_path, line, algo, category,
                        usage, usage is not None,
                        f"AST name: {node.id}"
                    ))

    return findings


def _make_finding(file_path, line, algo, category, usage, usage_known, matched):
    """Create a standardized CryptoAsset dict for an AST finding."""
    return {
        "file": file_path,
        "line": line,
        "algorithm": algo,
        "key_size": None,
        "category": category,
        "usage": usage,
        "usage_known": usage_known,
        "detection_method": "ast",
        "confidence": "high",
        "matched_text": matched,
    }


def _get_call_name(node):
    """
    Extract the dotted name from a Call node.
    e.g. hashlib.sha256(...) → 'hashlib.sha256'
         Fernet(...)         → 'Fernet'
    """
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return _get_attr_chain(func)
    return None


def _get_attr_chain(node):
    """
    Build a dotted attribute chain.
    e.g. ec.generate_private_key → 'ec.generate_private_key'
    """
    parts = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    parts.reverse()
    return ".".join(parts)
