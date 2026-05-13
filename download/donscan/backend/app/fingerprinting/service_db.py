"""
DonScan — Service Signature Database

Known service signatures for fingerprinting.

Built by Cysec Don | cysecdon@gmail.com
"""

SERVICE_SIGNATURES = {
    # SSH
    r"^SSH-2\.0-OpenSSH_([\d.p]+)": {
        "service": "ssh",
        "product": "OpenSSH",
        "version_group": 1,
        "vendor": "OpenBSD",
        "cpe": "cpe:/a:openbsd:openssh",
    },
    r"^SSH-2\.0-dropbear_([\d.]+)": {
        "service": "ssh",
        "product": "Dropbear SSH",
        "version_group": 1,
        "vendor": "Dropbear",
        "cpe": "cpe:/a:dropbear_ssh_project:dropbear_ssh",
    },
    # FTP
    r"^220.*vsFTPd\s+([\d.]+)": {
        "service": "ftp",
        "product": "vsFTPd",
        "version_group": 1,
        "vendor": "vsFTPd",
    },
    r"^220.*ProFTPD\s+([\d.]+)": {
        "service": "ftp",
        "product": "ProFTPD",
        "version_group": 1,
        "vendor": "ProFTPD Project",
    },
    # HTTP
    r"^HTTP/1\.[01]\s+\d+.*Server:\s*nginx/([\d.]+)": {
        "service": "http",
        "product": "Nginx",
        "version_group": 1,
        "vendor": "NGINX",
        "cpe": "cpe:/a:nginx:nginx",
    },
    r"^HTTP/1\.[01]\s+\d+.*Server:\s*Apache/([\d.]+)": {
        "service": "http",
        "product": "Apache HTTPD",
        "version_group": 1,
        "vendor": "Apache",
        "cpe": "cpe:/a:apache:http_server",
    },
    # MySQL
    r"^([\d.]+)-MariaDB": {
        "service": "mysql",
        "product": "MariaDB",
        "version_group": 1,
        "vendor": "MariaDB",
        "cpe": "cpe:/a:mariadb:mariadb",
    },
    # Redis
    r"-ERR.*NOTAUTH": {
        "service": "redis",
        "product": "Redis",
        "vendor": "Redis",
        "cpe": "cpe:/a:redis:redis",
    },
    # SMTP
    r"^220.*Postfix": {
        "service": "smtp",
        "product": "Postfix",
        "vendor": "Postfix",
    },
    r"^220.*Exim\s+([\d.]+)": {
        "service": "smtp",
        "product": "Exim",
        "version_group": 1,
        "vendor": "Exim",
    },
    # cPanel
    r"cpanel|cpsrvd|whm": {
        "service": "cpanel",
        "product": "cPanel",
        "vendor": "cPanel",
        "cpe": "cpe:/a:cpanel:cpanel",
    },
}


def match_banner(banner: str) -> list[dict]:
    """
    Match a service banner against the signature database.
    Returns a list of matching signatures with extracted version info.
    """
    import re
    matches = []

    for pattern, sig_info in SERVICE_SIGNATURES.items():
        match = re.search(pattern, banner, re.IGNORECASE | re.DOTALL)
        if match:
            result = dict(sig_info)
            version_group = result.pop("version_group", None)
            if version_group is not None and version_group <= len(match.groups()):
                result["version"] = match.group(version_group)
            matches.append(result)

    return matches
