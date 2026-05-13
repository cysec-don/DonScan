"""SSL Fingerprinting — DonScan"""
import ssl
import socket
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class SSLFingerprinter:
    """Extract SSL/TLS certificate and protocol information."""

    @staticmethod
    def _parse_cert_name(name_tuple) -> dict:
        """Parse subject/issuer tuple from getpeercert() into a dict."""
        result = {}
        if not name_tuple:
            return result
        try:
            for rdn in name_tuple:
                for field, value in rdn:
                    result[field] = value
        except Exception:
            pass
        return result

    def fingerprint(self, host: str, port: int = 443, timeout: float = 5.0) -> Optional[dict]:
        """Connect and extract SSL certificate fingerprint data."""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    protocol = ssock.version()
                    cipher = ssock.cipher()

                    # Also get DER cert for cryptography-based parsing
                    der_cert = ssock.getpeercert(binary_form=True)
                    subject = {}
                    issuer = {}
                    if der_cert:
                        try:
                            from cryptography import x509
                            from cryptography.hazmat.backends import default_backend
                            crypto_cert = x509.load_der_x509_certificate(der_cert, default_backend())
                            subject = {attr.oid._name: attr.value for attr in crypto_cert.subject}
                            issuer = {attr.oid._name: attr.value for attr in crypto_cert.issuer}
                        except Exception:
                            pass

                    return {
                        "protocol": protocol,
                        "cipher_name": cipher[0] if cipher else None,
                        "cipher_protocol": cipher[1] if cipher else None,
                        "cipher_bits": cipher[2] if cipher else None,
                        "subject": subject or (self._parse_cert_name(cert.get("subject", ())) if cert else None),
                        "issuer": issuer or (self._parse_cert_name(cert.get("issuer", ())) if cert else None),
                        "not_before": cert.get("notBefore") if cert else None,
                        "not_after": cert.get("notAfter") if cert else None,
                    }
        except Exception as e:
            logger.debug(f"SSL fingerprint failed for {host}:{port}: {e}")
            return None
