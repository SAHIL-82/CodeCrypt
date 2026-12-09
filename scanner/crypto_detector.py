"""
crypto_detector.py — Detects cryptographic artefacts using regex patterns.

Loads detection rules from config/crypto_patterns.json and scans file
content line-by-line.  Each match produces a CryptoAsset dictionary with
algorithm, location, category, confidence, and detected key size.
"""

import json
import os
import re


def _load_patterns():
    """Load crypto detection patterns from the JSON config file."""
    config_path = os.path.join(
        os.path.dirname(__file__), "..", "config", "crypto_patterns.json"
    )
    with open(config_path, "r") as f:
        data = json.load(f)
    return data["patterns"]


# Load once at module level so every call reuses the compiled regexes
_RAW_PATTERNS = _load_patterns()

# Pre-compile regex patterns for performance
COMPILED_PATTERNS = []
for entry in _RAW_PATTERNS:
    compiled_regex = [re.compile(p, re.IGNORECASE) for p in entry["regex_patterns"]]
    compiled_api = [re.compile(re.escape(p)) for p in entry.get("api_patterns", [])]
    COMPILED_PATTERNS.append({
        "algorithm": entry["algorithm"],
        "category": entry["category"],
        "key_sizes": entry.get("key_sizes", []),
        "regex": compiled_regex,
        "api": compiled_api,
    })


def detect_crypto_in_file(file_path, content):
    """
    Scan file content for cryptographic patterns.

    Args:
        file_path: Relative path (for display in results).
        content:   Full text content of the file.

    Returns:
        List of CryptoAsset dicts.
    """
    findings = []
    lines = content.split("\n")
    seen = set()  # (line_number, algorithm) to deduplicate

    for line_num, line in enumerate(lines, start=1):
        for pattern_entry in COMPILED_PATTERNS:
            algo = pattern_entry["algorithm"]

            # --- Try API patterns first (higher confidence) ---
            api_matched = False
            for api_re in pattern_entry["api"]:
                if api_re.search(line):
                    api_matched = True
                    break

            # --- Try regex patterns ---
            regex_matched = False
            if not api_matched:
                for rgx in pattern_entry["regex"]:
                    if rgx.search(line):
                        regex_matched = True
                        break

            if not api_matched and not regex_matched:
                continue

            # Deduplicate: same algorithm on same line
            dedup_key = (line_num, algo)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            # Determine confidence
            if api_matched:
                confidence = "high"
                detection_method = "api"
            else:
                confidence = "low"
                detection_method = "keyword"

            # Try to extract key size from the line
            key_size = _extract_key_size(line, pattern_entry["key_sizes"])

            # Build the algorithm name with key size if found
            display_algo = algo
            if key_size and algo in ("RSA", "AES"):
                display_algo = f"{algo}-{key_size}"

            # Determine usage from context
            usage, usage_known = _infer_usage(line, pattern_entry["category"])

            findings.append({
                "file": file_path,
                "line": line_num,
                "algorithm": display_algo,
                "key_size": key_size,
                "category": pattern_entry["category"],
                "usage": usage,
                "usage_known": usage_known,
                "detection_method": detection_method,
                "confidence": confidence,
                "matched_text": line.strip()[:120],
            })

    return findings


def _extract_key_size(line, known_sizes):
    """
    Try to find a key size number on the line that matches known sizes.
    For example, if the line contains '2048' and RSA knows about 2048, return it.
    """
    if not known_sizes:
        return None

    for size in known_sizes:
        if str(size) in line:
            return size
    return None


def _infer_usage(line, category):
    """
    Try to infer HOW the algorithm is being used from context clues.

    Returns:
        (usage_string_or_None, usage_known_bool)
    """
    line_lower = line.lower()

    # Signature-related keywords
    sign_keywords = ["sign", "verify", "signature", "certificate", "cert"]
    # Encryption-related keywords
    encrypt_keywords = ["encrypt", "decrypt", "cipher", "encipher"]
    # Key exchange keywords
    kex_keywords = ["key_exchange", "key exchange", "handshake", "shared_secret", "derive"]
    # Hashing keywords
    hash_keywords = ["hash", "digest", "checksum", "fingerprint"]

    if category == "Digital Signature":
        return "signing", True
    if category == "Key Exchange":
        return "key_exchange", True
    if category == "Hash":
        return "hashing", True
    if category in ("KDF", "MAC"):
        return "key_derivation" if category == "KDF" else "authentication", True

    # For Asymmetric / Symmetric, try to infer from line context
    for kw in sign_keywords:
        if kw in line_lower:
            return "signing", True
    for kw in encrypt_keywords:
        if kw in line_lower:
            return "encryption", True
    for kw in kex_keywords:
        if kw in line_lower:
            return "key_exchange", True
    for kw in hash_keywords:
        if kw in line_lower:
            return "hashing", True

    # Could not determine usage
    return None, False
