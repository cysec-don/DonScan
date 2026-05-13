"""Cipher Analyzer — DonScan — TLS cipher suite evaluation"""
import logging
from typing import Optional

logger = logging.getLogger(__name__)

# Weak cipher suites that should be avoided
WEAK_CIPHERS = {
    "RC4": "RC4 stream cipher is broken (CVE-2013-2566)",
    "DES": "DES cipher is too weak (56-bit key)",
    "3DES": "3DES is deprecated (SWEET32 attack)",
    "MD5": "MD5-based MACs are cryptographically broken",
    "NULL": "NULL cipher provides no encryption",
    "EXPORT": "Export-grade ciphers are deliberately weak (FREAK attack)",
    "anon": "Anonymous key exchange provides no authentication",
}

# Recommended TLS versions
TLS_VERSIONS = {
    "TLSv1.3": {"status": "recommended", "security": "excellent"},
    "TLSv1.2": {"status": "acceptable", "security": "good"},
    "TLSv1.1": {"status": "deprecated", "security": "weak"},
    "TLSv1.0": {"status": "deprecated", "security": "weak"},
    "SSLv3": {"status": "insecure", "security": "broken (POODLE)"},
    "SSLv2": {"status": "insecure", "security": "broken"},
}


def evaluate_cipher(cipher_name: str) -> dict:
    """Evaluate a cipher suite and return its security assessment."""
    issues = []
    is_weak = False

    for weak_pattern, description in WEAK_CIPHERS.items():
        if weak_pattern.upper() in cipher_name.upper():
            is_weak = True
            issues.append({
                "issue": f"Weak cipher component: {weak_pattern}",
                "description": description,
                "severity": "high",
            })

    # Check key length indicators
    if "_128_" in cipher_name or "128" in cipher_name:
        issues.append({
            "issue": "128-bit key",
            "description": "128-bit keys are acceptable but 256-bit is preferred",
            "severity": "info",
        })

    return {
        "cipher": cipher_name,
        "is_weak": is_weak,
        "issues": issues,
        "recommendation": "Use TLS 1.3 with AEAD ciphers (AES-256-GCM or ChaCha20-Poly1305)" if is_weak else None,
    }


def evaluate_tls_version(version: str) -> dict:
    """Evaluate a TLS protocol version."""
    info = TLS_VERSIONS.get(version, {"status": "unknown", "security": "unknown"})
    return {
        "version": version,
        "status": info["status"],
        "security": info["security"],
        "is_secure": info["status"] in ("recommended", "acceptable"),
        "recommendation": "Upgrade to TLS 1.3 or TLS 1.2" if info["status"] in ("deprecated", "insecure") else None,
    }
