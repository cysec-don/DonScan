"""SSL Fingerprinting — DonScan"""
import ssl
import socket
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class SSLFingerprinter:
    """Extract SSL/TLS certificate and protocol information."""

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

                    return {
                        "protocol": protocol,
                        "cipher_name": cipher[0] if cipher else None,
                        "cipher_protocol": cipher[1] if cipher else None,
                        "cipher_bits": cipher[2] if cipher else None,
                        "subject": dict(cert.get("subject", ())) if cert else None,
                        "issuer": dict(cert.get("issuer", ())) if cert else None,
                        "not_before": cert.get("notBefore") if cert else None,
                        "not_after": cert.get("notAfter") if cert else None,
                    }
        except Exception as e:
            logger.debug(f"SSL fingerprint failed for {host}:{port}: {e}")
            return None
