"""
risk_engine.py — Rule-based quantum risk classification.

Classifies each cryptographic finding as HIGH, LOW, or REVIEW.
No machine learning — every rule is a simple, transparent Python condition
with a human-readable explanation.

Risk tiers:
  HIGH   — Known to be broken classically, or will be broken by a
           sufficiently capable quantum computer.
  LOW    — Considered secure for the foreseeable future; quantum attacks
           offer only limited (sub-exponential) speedup.
  REVIEW — Insufficient context for automated classification.
           Manual/contextual review is recommended.
"""

# ──────────────────────────────────────────────────────────────────────
# RISK RULES
# Each rule maps an algorithm (or category) to (risk_level, reason).
# These are technically defensible and cite the underlying threat.
# ──────────────────────────────────────────────────────────────────────

ALGORITHM_RISK = {
    # --- Asymmetric / Public-Key (HIGH — Shor's algorithm) ---
    "RSA": (
        "HIGH",
        "RSA relies on the difficulty of integer factorisation. "
        "A sufficiently capable quantum computer running Shor's algorithm "
        "could solve this in polynomial time, breaking RSA at any key size."
    ),
    "ECDSA": (
        "HIGH",
        "ECDSA relies on the elliptic-curve discrete logarithm problem (ECDLP). "
        "Shor's algorithm on a sufficiently capable quantum computer "
        "solves ECDLP efficiently, breaking ECDSA regardless of curve."
    ),
    "ECDH": (
        "HIGH",
        "ECDH key exchange relies on ECDLP, which Shor's algorithm can solve "
        "efficiently on a sufficiently capable quantum computer."
    ),
    "Ed25519": (
        "HIGH",
        "Ed25519 is based on elliptic-curve cryptography and is vulnerable "
        "to Shor's algorithm on a sufficiently capable quantum computer."
    ),
    "DH": (
        "HIGH",
        "Diffie-Hellman relies on the discrete logarithm problem, "
        "which Shor's algorithm can solve efficiently."
    ),

    # --- Symmetric (LOW — Grover gives only quadratic speedup) ---
    "AES-128": (
        "LOW",
        "AES-128 is a symmetric algorithm. Grover's algorithm provides "
        "a quadratic speedup (reducing effective security to ~64 bits), "
        "but this still requires an impractical number of quantum operations. "
        "NIST currently considers AES-128 acceptable."
    ),
    "AES-192": (
        "LOW",
        "AES-192 retains strong security margins even under Grover's algorithm."
    ),
    "AES-256": (
        "LOW",
        "AES-256 retains ~128-bit security under Grover's algorithm, "
        "which is well above practical attack thresholds."
    ),
    "AES": (
        "LOW",
        "AES (unspecified key size) is a symmetric algorithm. "
        "Symmetric cryptography is more resilient to quantum attacks than "
        "public-key cryptography. Review the key size for completeness."
    ),

    # --- Classically broken / deprecated (HIGH) ---
    "DES": (
        "HIGH",
        "DES uses a 56-bit key and has been broken by brute force since 1999. "
        "It is deprecated and insecure regardless of quantum computing."
    ),
    "3DES": (
        "HIGH",
        "3DES was deprecated by NIST in 2023 due to its 64-bit block size "
        "(Sweet32 attack) and is no longer recommended for any use."
    ),
    "SHA-1": (
        "HIGH",
        "SHA-1 collision attacks have been demonstrated (SHAttered, 2017). "
        "It is deprecated by NIST and major browsers."
    ),
    "MD5": (
        "HIGH",
        "MD5 is cryptographically broken — collision attacks are trivially "
        "practical since 2004. It must not be used for security purposes."
    ),

    # --- Hashes (LOW — adequate quantum margin) ---
    "SHA-256": (
        "LOW",
        "SHA-256 has adequate security margins. Grover's algorithm gives "
        "at most a quadratic speedup on preimage attacks (reducing to "
        "~128-bit security), which remains safe."
    ),
    "SHA-384": (
        "LOW",
        "SHA-384 retains strong security margins under quantum speedups."
    ),
    "SHA-512": (
        "LOW",
        "SHA-512 retains ~256-bit preimage security under Grover's algorithm."
    ),

    # --- Deprecated protocols (HIGH) ---
    "SSLv3": (
        "HIGH",
        "SSLv2 and SSLv3 have known critical vulnerabilities (POODLE, DROWN) "
        "and are deprecated. They are insecure regardless of quantum computing."
    ),
}

# Categories that require contextual review unless a specific algorithm
# gave them a definitive classification above.
REVIEW_CATEGORIES = {"KDF", "MAC", "Protocol"}


def analyze_risk(asset):
    """
    Classify the quantum risk of a cryptographic asset.

    Args:
        asset: A CryptoAsset dict with at least 'algorithm' and 'category'.

    Returns:
        dict with keys: risk_level, risk_reason
    """
    algo = asset["algorithm"]
    category = asset.get("category", "")

    # Strip key size suffix for lookup (e.g. "RSA-2048" → "RSA")
    base_algo = algo.split("-")[0] if "-" in algo else algo

    # --- 1. Direct algorithm match ---
    if algo in ALGORITHM_RISK:
        level, reason = ALGORITHM_RISK[algo]
        return {"risk_level": level, "risk_reason": reason}

    # --- 2. Base algorithm match (handles RSA-2048, RSA-4096, etc.) ---
    if base_algo in ALGORITHM_RISK:
        level, reason = ALGORITHM_RISK[base_algo]
        return {"risk_level": level, "risk_reason": reason}

    # --- 3. HMAC — depends on underlying hash ---
    if base_algo == "HMAC":
        return _assess_hmac(asset)

    # --- 4. KDF / MAC / Protocol — contextual review ---
    if category in REVIEW_CATEGORIES:
        return {
            "risk_level": "REVIEW",
            "risk_reason": (
                f"{algo} belongs to the '{category}' category. Its quantum "
                "risk depends on the underlying primitives and configuration. "
                "Manual review is recommended."
            ),
        }

    # --- 5. TLS/SSL generic mention ---
    if base_algo == "TLS":
        return {
            "risk_level": "REVIEW",
            "risk_reason": (
                "A generic TLS/SSL reference was detected. The actual quantum "
                "risk depends on the negotiated cipher suite and protocol version. "
                "Review the TLS configuration to determine which algorithms are in use."
            ),
        }

    # --- 6. Unknown algorithm ---
    return {
        "risk_level": "REVIEW",
        "risk_reason": (
            f"'{algo}' was detected but is not in the known risk database. "
            "Manual review is recommended to determine quantum risk."
        ),
    }


def _assess_hmac(asset):
    """
    Assess HMAC risk based on whether the underlying hash is identifiable.
    For example, HMAC-SHA256 inherits SHA-256's LOW risk,
    while HMAC alone gets REVIEW.
    """
    matched_text = asset.get("matched_text", "").lower()

    # Try to identify the hash used with HMAC
    if "sha256" in matched_text or "sha-256" in matched_text:
        return {
            "risk_level": "LOW",
            "risk_reason": "HMAC with SHA-256 — the underlying hash is quantum-resilient.",
        }
    if "sha1" in matched_text or "sha-1" in matched_text:
        return {
            "risk_level": "HIGH",
            "risk_reason": "HMAC with SHA-1 — the underlying hash is deprecated.",
        }
    if "md5" in matched_text:
        return {
            "risk_level": "HIGH",
            "risk_reason": "HMAC with MD5 — the underlying hash is cryptographically broken.",
        }

    # Cannot determine underlying hash
    return {
        "risk_level": "REVIEW",
        "risk_reason": (
            "HMAC was detected but the underlying hash function could not be "
            "determined from context. Manual review is required."
        ),
    }
