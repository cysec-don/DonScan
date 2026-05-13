"""
DonScan — TLS Certificate Analyzer

Analyzes SSL/TLS certificates for security issues.

Built by Cysec Don | cysecdon@gmail.com
"""

import ssl
import socket
import logging
from datetime import datetime, timezone
from typing import Optional

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes

logger = logging.getLogger(__name__)


class CertificateInfo:
    """Parsed SSL/TLS certificate information."""

    def __init__(self):
        self.subject: dict = {}
        self.issuer: dict = {}
        self.serial_number: Optional[int] = None
        self.not_before: Optional[datetime] = None
        self.not_after: Optional[datetime] = None
        self.is_expired: bool = False
        self.is_self_signed: bool = False
        self.san_names: list[str] = []
        self.signature_algorithm: str = ""
        self.key_size: Optional[int] = None
        self.key_type: str = ""
        self.fingerprint_sha256: str = ""
        self.issues: list[dict] = []

    def to_dict(self) -> dict:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "serial_number": self.serial_number,
            "not_before": self.not_before.isoformat() if self.not_before else None,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "is_expired": self.is_expired,
            "is_self_signed": self.is_self_signed,
            "san_names": self.san_names,
            "signature_algorithm": self.signature_algorithm,
            "key_size": self.key_size,
            "key_type": self.key_type,
            "fingerprint_sha256": self.fingerprint_sha256,
            "issues": self.issues,
        }


class CertificateAnalyzer:
    """Analyzes SSL/TLS certificates for security issues."""

    def analyze(self, host: str, port: int = 443) -> Optional[CertificateInfo]:
        """
        Connect to a host and analyze its SSL/TLS certificate.
        Returns a CertificateInfo object with all findings.
        """
        info = CertificateInfo()

        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    der_cert = ssock.getpeercert(binary_form=True)
                    cert_dict = ssock.getpeercert()

            if not der_cert:
                return None

            # Parse with cryptography library
            cert = x509.load_der_x509_certificate(der_cert, default_backend())

            # Extract subject and issuer from the cryptography library (more reliable than getpeercert)
            info.subject = self._parse_cert_name(cert.subject)
            info.issuer = self._parse_cert_name(cert.issuer)
            info.serial_number = cert.serial_number
            info.not_before = cert.not_valid_before_utc
            info.not_after = cert.not_valid_after_utc

            # Extract SAN
            try:
                san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                info.san_names = san_ext.value.get_values_for_type(x509.DNSName)
            except x509.ExtensionNotFound:
                pass

            # Check expiry
            now = datetime.now(timezone.utc)
            if cert.not_valid_after_utc < now:
                info.is_expired = True
                info.issues.append({
                    "severity": "high",
                    "title": "Expired Certificate",
                    "description": f"Certificate expired on {cert.not_valid_after_utc.isoformat()}",
                })

            # Check if expiring soon (30 days)
            days_until_expiry = (cert.not_valid_after_utc - now).days
            if 0 < days_until_expiry <= 30:
                info.issues.append({
                    "severity": "medium",
                    "title": "Certificate Expiring Soon",
                    "description": f"Certificate expires in {days_until_expiry} days",
                })

            # Check self-signed
            if cert.issuer == cert.subject:
                info.is_self_signed = True
                info.issues.append({
                    "severity": "medium",
                    "title": "Self-Signed Certificate",
                    "description": "The certificate is self-signed, which may indicate a misconfiguration",
                })

            # Check key size
            public_key = cert.public_key()
            if hasattr(public_key, "key_size"):
                info.key_size = public_key.key_size
                if public_key.key_size < 2048:
                    info.issues.append({
                        "severity": "high",
                        "title": "Weak Key Size",
                        "description": f"Certificate key size is {public_key.key_size} bits (minimum 2048 recommended)",
                    })

            # Check signature algorithm
            info.signature_algorithm = cert.signature_algorithm_oid._name
            if "sha1" in info.signature_algorithm.lower() or "md5" in info.signature_algorithm.lower():
                info.issues.append({
                    "severity": "high",
                    "title": "Weak Signature Algorithm",
                    "description": f"Certificate uses weak signature algorithm: {info.signature_algorithm}",
                })

            # Fingerprint
            info.fingerprint_sha256 = cert.fingerprint(hashes.SHA256()).hex()

        except Exception as e:
            logger.debug(f"Certificate analysis failed for {host}:{port}: {e}")
            info.issues.append({
                "severity": "info",
                "title": "Certificate Analysis Failed",
                "description": str(e),
            })

        return info

    @staticmethod
    def _parse_cert_name(name) -> dict:
        """Parse an x509 Name object into a dict of field→value pairs."""
        result = {}
        try:
            for attr in name:
                result[attr.oid._name] = attr.value
        except Exception:
            pass
        return result

    @staticmethod
    def _parse_asn1_time(time_str: Optional[str]) -> Optional[datetime]:
        """Parse ASN.1 time format from SSL certificate."""
        if not time_str:
            return None
        try:
            return datetime.strptime(time_str, "%b %d %H:%M:%S %Y %Z")
        except ValueError:
            return None
