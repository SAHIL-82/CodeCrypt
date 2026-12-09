"""
recommendation_engine.py — Usage-aware PQC recommendation engine.

Maps vulnerable/risky algorithms to appropriate post-quantum (PQC)
or classical alternatives based on the *detected usage*.

Key principle: if usage is unknown, the engine recommends manual review
rather than guessing an inappropriate replacement.

PQC standards referenced:
  - ML-KEM  (CRYSTALS-Kyber)  — FIPS 203  — key encapsulation
  - ML-DSA  (CRYSTALS-Dilithium) — FIPS 204 — digital signatures
  - SLH-DSA (SPHINCS+)        — FIPS 205  — stateless hash-based signatures
"""

import os

# ──────────────────────────────────────────────────────────────────────
# RECOMMENDATION TABLE
# Key: (base_algorithm, usage)  or  (base_algorithm, None) for fallback
# Value: dict with recommended, standard, migration_note
# ──────────────────────────────────────────────────────────────────────

_RECOMMENDATIONS = {
    # RSA — usage matters
    ("RSA", "encryption"): {
        "recommended": "ML-KEM (CRYSTALS-Kyber) + symmetric encryption",
        "standard": "FIPS 203",
        "migration_note": (
            "RSA direct encryption should be replaced by a KEM-based architecture: "
            "use ML-KEM for key encapsulation, then encrypt data with a symmetric "
            "algorithm (e.g. AES-256). This is the standard approach in post-quantum "
            "hybrid designs."
        ),
    },
    ("RSA", "key_exchange"): {
        "recommended": "ML-KEM (CRYSTALS-Kyber)",
        "standard": "FIPS 203",
        "migration_note": (
            "Replace RSA-based key establishment with ML-KEM, which provides "
            "IND-CCA2-secure key encapsulation resistant to quantum attacks."
        ),
    },
    ("RSA", "signing"): {
        "recommended": "ML-DSA (CRYSTALS-Dilithium)",
        "standard": "FIPS 204",
        "migration_note": (
            "Replace RSA signatures with ML-DSA, NIST's primary post-quantum "
            "digital signature standard."
        ),
    },

    # ECDSA — digital signatures
    ("ECDSA", "signing"): {
        "recommended": "ML-DSA (CRYSTALS-Dilithium)",
        "standard": "FIPS 204",
        "migration_note": (
            "Replace ECDSA with ML-DSA for digital signatures. "
            "SLH-DSA (SPHINCS+, FIPS 205) is an alternative that relies only on "
            "hash functions but has larger signatures."
        ),
    },

    # Ed25519
    ("Ed25519", "signing"): {
        "recommended": "ML-DSA (CRYSTALS-Dilithium)",
        "standard": "FIPS 204",
        "migration_note": (
            "Replace Ed25519 with ML-DSA. SLH-DSA (FIPS 205) is an alternative "
            "if a hash-based signature scheme is preferred."
        ),
    },

    # ECDH / DH — key exchange
    ("ECDH", "key_exchange"): {
        "recommended": "ML-KEM (CRYSTALS-Kyber)",
        "standard": "FIPS 203",
        "migration_note": (
            "Replace ECDH key exchange with ML-KEM for quantum-resistant "
            "key establishment."
        ),
    },
    ("DH", "key_exchange"): {
        "recommended": "ML-KEM (CRYSTALS-Kyber)",
        "standard": "FIPS 203",
        "migration_note": (
            "Replace Diffie-Hellman with ML-KEM for quantum-resistant "
            "key establishment."
        ),
    },

    # Classically broken — recommend immediate classical replacement
    ("DES", None): {
        "recommended": "AES-256",
        "standard": None,
        "migration_note": "DES is broken. Replace with AES-256 immediately.",
    },
    ("3DES", None): {
        "recommended": "AES-256",
        "standard": None,
        "migration_note": "3DES is deprecated by NIST. Replace with AES-256.",
    },
    ("SHA-1", None): {
        "recommended": "SHA-256 or SHA-3",
        "standard": None,
        "migration_note": "SHA-1 is deprecated. Replace with SHA-256 or SHA-3.",
    },
    ("MD5", None): {
        "recommended": "SHA-256 or SHA-3",
        "standard": None,
        "migration_note": (
            "MD5 is cryptographically broken. Replace with SHA-256 or SHA-3 "
            "for any security-sensitive use."
        ),
    },
    ("SSLv3", None): {
        "recommended": "TLS 1.2 or TLS 1.3",
        "standard": None,
        "migration_note": (
            "SSLv2/SSLv3 are deprecated and vulnerable. Use TLS 1.2+ at minimum."
        ),
    },
}


def get_recommendation(asset):
    """
    Generate a PQC / migration recommendation for a cryptographic asset.

    Args:
        asset: CryptoAsset dict (must have algorithm, category, usage,
               usage_known, risk_level).

    Returns:
        dict with: recommended, standard, migration_note
        — or a "manual review" note if usage is unknown.
    """
    algo = asset["algorithm"]
    usage = asset.get("usage")
    usage_known = asset.get("usage_known", False)
    risk_level = asset.get("risk_level", "REVIEW")

    # LOW risk items — no migration needed
    if risk_level == "LOW":
        return {
            "recommended": "No immediate action required",
            "standard": None,
            "migration_note": (
                f"{algo} is assessed as LOW quantum risk. "
                "Continue using with standard best practices."
            ),
        }

    # REVIEW items — manual review
    if risk_level == "REVIEW":
        return {
            "recommended": "Manual review required",
            "standard": None,
            "migration_note": (
                f"{algo} requires manual review to determine quantum risk "
                "and appropriate migration path."
            ),
        }

    # HIGH risk — try to find a specific recommendation
    base_algo = algo.split("-")[0] if "-" in algo else algo

    # Look up by (base_algo, usage) first
    key = (base_algo, usage)
    if key in _RECOMMENDATIONS:
        return _RECOMMENDATIONS[key]

    # Fallback: (base_algo, None) for algorithms where usage doesn't matter
    # (classically broken algorithms like DES, MD5, etc.)
    key_fallback = (base_algo, None)
    if key_fallback in _RECOMMENDATIONS:
        return _RECOMMENDATIONS[key_fallback]

    # HIGH risk but usage unknown — cannot recommend specific PQC
    if not usage_known:
        return {
            "recommended": "Manual review required",
            "standard": None,
            "migration_note": (
                f"{algo} is classified as HIGH quantum risk, but its usage "
                "(signing, encryption, key exchange) could not be determined "
                "from context. Determine the usage first, then select the "
                "appropriate post-quantum replacement: "
                "ML-KEM (FIPS 203) for key establishment, or "
                "ML-DSA (FIPS 204) for digital signatures."
            ),
        }

    # HIGH risk, usage known, but no specific recommendation mapped
    return {
        "recommended": "Consult NIST PQC standards",
        "standard": "FIPS 203 / 204 / 205",
        "migration_note": (
            f"{algo} (used for {usage}) is HIGH quantum risk. "
            "Consult NIST post-quantum standards for the appropriate replacement."
        ),
    }


# ──────────────────────────────────────────────────────────────────────
# Language-aware implementation hints
# ──────────────────────────────────────────────────────────────────────
# Maps file extension -> language, and (language, kind) -> how to implement
# the recommended replacement in THAT language.

_EXT_LANG = {
    ".py": "Python", ".js": "JavaScript", ".ts": "TypeScript", ".java": "Java",
    ".c": "C/C++", ".cpp": "C/C++", ".h": "C/C++", ".go": "Go", ".rs": "Rust",
    ".rb": "Ruby", ".sh": "Shell", ".bat": "Shell", ".ps1": "Shell",
}

_OPENSSL = "OpenSSL 3.5+ (native ML-KEM / ML-DSA / SLH-DSA)"

_IMPL = {
    "Python": {
        "kem": "liboqs-python: oqs.KeyEncapsulation('ML-KEM-768')",
        "sig": "liboqs-python: oqs.Signature('ML-DSA-65')",
        "hash": "hashlib.sha3_256() or hashlib.sha256()",
        "sym": "cryptography: AESGCM(key) with a 256-bit key",
        "tls": "ssl.SSLContext with minimum_version = ssl.TLSVersion.TLSv1_2",
    },
    "Java": {
        "kem": "JDK 24+ javax.crypto.KEM (ML-KEM) or Bouncy Castle (bcprov, 1.79+)",
        "sig": "JDK 24+ Signature 'ML-DSA' or Bouncy Castle (bcprov, 1.79+)",
        "hash": "MessageDigest.getInstance(\"SHA-256\") or \"SHA3-256\"",
        "sym": "Cipher.getInstance(\"AES/GCM/NoPadding\") with a 256-bit key",
        "tls": "SSLContext.getInstance(\"TLSv1.3\")",
    },
    "JavaScript": {
        "kem": "@noble/post-quantum: ml_kem768",
        "sig": "@noble/post-quantum: ml_dsa65",
        "hash": "crypto.createHash('sha256') or 'sha3-256'",
        "sym": "crypto.createCipheriv('aes-256-gcm', key, iv)",
        "tls": "tls options: { minVersion: 'TLSv1.2' }",
    },
    "Go": {
        "kem": "stdlib crypto/mlkem (Go 1.24+): mlkem.GenerateKey768()",
        "sig": "cloudflare/circl: sign/mldsa/mldsa65",
        "hash": "crypto/sha256 or golang.org/x/crypto/sha3",
        "sym": "crypto/aes + cipher.NewGCM with a 256-bit key",
        "tls": "tls.Config{MinVersion: tls.VersionTLS12}",
    },
    "Rust": {
        "kem": "RustCrypto `ml-kem` crate (or `oqs` crate)",
        "sig": "RustCrypto `ml-dsa` crate (or `oqs` crate)",
        "hash": "`sha2` / `sha3` crates",
        "sym": "`aes-gcm` crate with a 256-bit key",
        "tls": "rustls (TLS 1.2/1.3 only)",
    },
    "C/C++": {
        "kem": f"liboqs: OQS_KEM_new(OQS_KEM_alg_ml_kem_768), or {_OPENSSL}",
        "sig": f"liboqs: OQS_SIG_new(OQS_SIG_alg_ml_dsa_65), or {_OPENSSL}",
        "hash": "OpenSSL EVP_sha256() / EVP_sha3_256()",
        "sym": "OpenSSL EVP_aes_256_gcm()",
        "tls": "SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)",
    },
    "Ruby": {
        "kem": f"no mature native gem: use {_OPENSSL} or liboqs via FFI",
        "sig": f"no mature native gem: use {_OPENSSL} or liboqs via FFI",
        "hash": "Digest::SHA256 / Digest::SHA3",
        "sym": "OpenSSL::Cipher.new('aes-256-gcm')",
        "tls": "OpenSSL::SSL::SSLContext#min_version = :TLS1_2",
    },
    "Shell": {
        "kem": f"{_OPENSSL}: openssl genpkey -algorithm ML-KEM-768",
        "sig": f"{_OPENSSL}: openssl genpkey -algorithm ML-DSA-65",
        "hash": "openssl dgst -sha256 (or -sha3-256)",
        "sym": "openssl enc -aes-256-gcm / age / gpg with AES-256",
        "tls": "openssl s_client -tls1_3",
    },
}


_IMPL["TypeScript"] = _IMPL["JavaScript"]


def _kind(recommended):
    r = (recommended or "").upper()
    if "ML-KEM" in r:
        return "kem"
    if "ML-DSA" in r or "SLH-DSA" in r:
        return "sig"
    if "SHA" in r:
        return "hash"
    if "AES" in r:
        return "sym"
    if "TLS" in r:
        return "tls"
    return None


def _asset_lang(asset):
    """Language of the file; for non-code files fall back to the project's main language."""
    ext = os.path.splitext(asset.get("file", ""))[1].lower()
    lang = _EXT_LANG.get(ext)
    if lang == "JavaScript" and ext == ".ts":
        lang = "TypeScript"
    return lang or asset.get("project_language")


def project_main_language(file_paths):
    """Most common source-code language among the given file paths (or None)."""
    counts = {}
    for p in file_paths:
        ext = os.path.splitext(p)[1].lower()
        lang = _EXT_LANG.get(ext)
        if lang == "JavaScript" and ext == ".ts":
            lang = "TypeScript"
        if lang and lang != "Shell":
            counts[lang] = counts.get(lang, 0) + 1
    return max(counts, key=counts.get) if counts else None


def _kinds(asset, recommendation):
    """Which replacement kinds apply. Unknown-usage HIGH asymmetric -> both KEM and signature."""
    kind = _kind(recommendation.get("recommended"))
    if kind:
        return [kind]
    if (asset.get("risk_level") == "HIGH"
            and "manual review" in (recommendation.get("recommended") or "").lower()):
        return ["kem", "sig"]
    return []


def get_implementation_hint(asset, recommendation):
    """
    Return a hint on how to implement the recommended replacement in the
    language of the file (or of the project, for docs/config files).
    Returns None when there is no concrete replacement.
    """
    lang = _asset_lang(asset)
    hints = [f"{k.upper()}: {_IMPL.get(lang, {}).get(k)}"
             for k in _kinds(asset, recommendation) if _IMPL.get(lang, {}).get(k)]
    if not hints:
        return None
    if len(hints) == 1:
        return f"{lang}: {hints[0].split(': ', 1)[1]}"
    return f"{lang} (pick by usage): " + " | ".join(hints)


# ──────────────────────────────────────────────────────────────────────
# Replacement code snippets (language, kind) -> (code fence language, code)
# ──────────────────────────────────────────────────────────────────────
_CODE = {
    ("Python", "kem"): ("python", '''import oqs  # pip install liboqs-python

with oqs.KeyEncapsulation("ML-KEM-768") as receiver:
    public_key = receiver.generate_keypair()
    with oqs.KeyEncapsulation("ML-KEM-768") as sender:
        ciphertext, shared_secret = sender.encap_secret(public_key)
    assert receiver.decap_secret(ciphertext) == shared_secret
# Derive an AES-256-GCM key from shared_secret (e.g. HKDF) to encrypt data'''),
    ("Python", "sig"): ("python", '''import oqs  # pip install liboqs-python

message = b"data to sign"
with oqs.Signature("ML-DSA-65") as signer:
    public_key = signer.generate_keypair()
    signature = signer.sign(message)
with oqs.Signature("ML-DSA-65") as verifier:
    assert verifier.verify(message, signature, public_key)'''),
    ("Python", "hash"): ("python", '''import hashlib

digest = hashlib.sha3_256(data).hexdigest()'''),
    ("Python", "sym"): ("python", '''import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = AESGCM.generate_key(bit_length=256)
nonce = os.urandom(12)
ciphertext = AESGCM(key).encrypt(nonce, data, None)'''),
    ("Java", "kem"): ("java", '''// JDK 24+
KeyPair kp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated enc = kem.newEncapsulator(kp.getPublic()).encapsulate();
SecretKey secret = enc.key();   // use to derive an AES-256 key
SecretKey same = kem.newDecapsulator(kp.getPrivate()).decapsulate(enc.encapsulation());'''),
    ("Java", "sig"): ("java", '''// JDK 24+
KeyPair kp = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
Signature s = Signature.getInstance("ML-DSA-65");
s.initSign(kp.getPrivate());
s.update(message);
byte[] sig = s.sign();'''),
    ("Java", "hash"): ("java", '''byte[] digest = MessageDigest.getInstance("SHA3-256").digest(data);'''),
    ("JavaScript", "kem"): ("javascript", '''// npm i @noble/post-quantum  (check the docs for your installed version)
import { ml_kem768 } from '@noble/post-quantum/ml-kem';

const { publicKey, secretKey } = ml_kem768.keygen();
const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
const same = ml_kem768.decapsulate(cipherText, secretKey);'''),
    ("JavaScript", "sig"): ("javascript", '''// npm i @noble/post-quantum  (argument order depends on the installed version)
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';

const { publicKey, secretKey } = ml_dsa65.keygen();
const signature = ml_dsa65.sign(secretKey, message);
const ok = ml_dsa65.verify(publicKey, message, signature);'''),
    ("JavaScript", "hash"): ("javascript", '''import { createHash } from 'node:crypto';

const digest = createHash('sha3-256').update(data).digest('hex');'''),
    ("Go", "kem"): ("go", '''// Go 1.24+, import "crypto/mlkem"
dk, _ := mlkem.GenerateKey768()
sharedKey, ciphertext := dk.EncapsulationKey().Encapsulate()
same, _ := dk.Decapsulate(ciphertext)'''),
    ("Go", "sig"): ("go", '''// go get github.com/cloudflare/circl
pk, sk, _ := mldsa65.GenerateKey(rand.Reader)
sig := make([]byte, mldsa65.SignatureSize)
_ = mldsa65.SignTo(sk, message, nil, false, sig)
ok := mldsa65.Verify(pk, message, nil, sig)'''),
    ("Go", "hash"): ("go", '''// import "golang.org/x/crypto/sha3"
digest := sha3.Sum256(data)'''),
    ("C/C++", "kem"): ("c", '''#include <oqs/oqs.h>   // liboqs

OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
OQS_KEM_keypair(kem, public_key, secret_key);
OQS_KEM_encaps(kem, ciphertext, shared_secret_a, public_key);
OQS_KEM_decaps(kem, shared_secret_b, ciphertext, secret_key);
OQS_KEM_free(kem);'''),
    ("C/C++", "sig"): ("c", '''#include <oqs/oqs.h>   // liboqs

OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
OQS_SIG_keypair(sig, public_key, secret_key);
OQS_SIG_sign(sig, signature, &sig_len, message, msg_len, secret_key);
OQS_SIG_verify(sig, message, msg_len, signature, sig_len, public_key);
OQS_SIG_free(sig);'''),
    ("Shell", "kem"): ("bash", "openssl genpkey -algorithm ML-KEM-768 -out kem_key.pem   # OpenSSL 3.5+"),
    ("Shell", "sig"): ("bash", "openssl genpkey -algorithm ML-DSA-65 -out dsa_key.pem   # OpenSSL 3.5+"),
    ("Shell", "hash"): ("bash", "openssl dgst -sha3-256 file"),
}
_CODE[("TypeScript", "kem")] = _CODE[("JavaScript", "kem")]
_CODE[("TypeScript", "sig")] = _CODE[("JavaScript", "sig")]
_CODE[("TypeScript", "hash")] = _CODE[("JavaScript", "hash")]


def get_replacement_code(asset, recommendation):
    """Return (fence_language, code) in the file's/project's language, or None."""
    lang = _asset_lang(asset)
    kinds = _kinds(asset, recommendation)
    parts = [(k, _CODE.get((lang, k))) for k in kinds]
    parts = [(k, c) for k, c in parts if c]
    if not parts:
        return None
    if len(parts) == 1:
        return parts[0][1]
    fence = parts[0][1][0]
    cm = "#" if fence in ("python", "bash") else "//"
    titles = {"kem": "If used for key exchange / encryption -> ML-KEM",
              "sig": "If used for signing -> ML-DSA"}
    return fence, "\n\n".join(f"{cm} --- {titles[k]} ---\n{c[1]}" for k, c in parts)
