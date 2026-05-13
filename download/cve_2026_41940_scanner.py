#!/usr/bin/env python3
"""
==========================================================================
  CVE-2026-41940 - cPanel & WHM Authentication Bypass Vulnerability Scanner
==========================================================================

  Creator  : Cysec Don
  Email    : cysecdon@gmail.com
  Date     : 2026
  License  : MIT

  DESCRIPTION:
  This scanner detects CVE-2026-41940, a critical (CVSS 9.8) authentication
  bypass vulnerability in cPanel & WHM. The vulnerability stems from CRLF
  injection in the session-file handling of cpsrvd, allowing unauthenticated
  remote attackers to inject crafted lines into pre-authentication session
  files. When cpsrvd re-parses these files, the injected content is treated
  as valid session data, effectively bypassing authentication.

  AFFECTED VERSIONS:
  All cPanel & WHM versions after 11.40 prior to the patched releases.

  PATCHED VERSIONS:
  - 11.110.0.97  (Tier 110)
  - 11.118.0.63  (Tier 118)
  - 11.126.0.54  (Tier 126)
  - 11.132.0.29  (Tier 132)
  - 11.134.0.20  (Tier 134)
  - 11.136.0.5   (Tier 136)

  DISCLAIMER:
  This tool is intended for authorized security assessment only.
  Only scan systems you own or have explicit written permission to test.
  Unauthorized scanning of systems is illegal and unethical.

==========================================================================
"""

import sys
import os
import re
import time
import json
import argparse
import ipaddress
import threading
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print("[!] 'requests' library is required. Install with: pip install requests")
    sys.exit(1)

try:
    from colorama import init, Fore, Style, Back
    init(autoreset=True)
except ImportError:
    # Fallback: define no-op color helpers if colorama is missing
    class _F:
        def __getattr__(self, name):
            return ""
    Fore = Style = Back = _F()

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
VERSION = "1.2.0"
CREATOR = "Cysec Don"
CREATOR_EMAIL = "cysecdon@gmail.com"
CVE_ID = "CVE-2026-41940"
CVE_DESCRIPTION = "cPanel & WHM Authentication Bypass via CRLF Injection in Session Handling"
CVSS_SCORE = "9.8 CRITICAL"
CWE_ID = "CWE-306 (Missing Authentication for Critical Function)"

# Patched versions per tier
PATCHED_VERSIONS = {
    110: "11.110.0.97",
    118: "11.118.0.63",
    126: "11.126.0.54",
    132: "11.132.0.29",
    134: "11.134.0.20",
    136: "11.136.0.5",
}

# Default cPanel / WHM ports
DEFAULT_PORTS = {
    "cpanel_http": 2082,
    "cpanel_https": 2083,
    "whm_http": 2086,
    "whm_https": 2087,
}

# Common cPanel endpoints that reveal version info
VERSION_ENDPOINTS = [
    "/cpanel_api/v1/version",
    "/login/",
    "/",
    "/cpsess",
    "/json-api/cpanel?cpanel_jsonapi_apiversion=2&cpanel_jsonapi_module=Stats&cpanel_jsonapi_func=getstats",
]

# Indicators in HTTP response headers that suggest cPanel
CPANEL_HEADERS = [
    "cpanel",
    "cpsrvd",
    "x-cpanel",
]

# Session-related endpoints for probing the CRLF injection surface
SESSION_PROBE_ENDPOINTS = [
    "/login/?login=1",
    "/login/?login_only=1",
    "/cpanel_api/v1/auth_session",
]

# Timeout settings
CONNECT_TIMEOUT = 10
READ_TIMEOUT = 15

# Thread lock for console output
print_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Splash Screen
# ---------------------------------------------------------------------------
def show_splash():
    """Display the splash screen with ASCII art and credits."""
    splash = r"""
{cyan}╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║  {red} ██████╗██████╗ {cyan}     ███████╗ ██████╗ ███████╗███████╗ ██████╗ ███╗   ██╗ ██████╗   ║
║  {red}██╔════╝██╔══██╗{cyan}     ██╔════╝██╔═══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║██╔════╝   ║
║  {red}██║     ██████╔╝{cyan}     ███████╗██║   ██║█████╗  █████╗  ██║   ██║██╔██╗ ██║██║  ███╗  ║
║  {red}██║     ██╔══██╗{cyan}     ╚════██║██║   ██║██╔══╝  ██╔══╝  ██║   ██║██║╚██╗██║██║   ██║  ║
║  {red}╚██████╗██║  ██║{cyan}     ███████║╚██████╔╝██║     ██║     ╚██████╔╝██║ ╚████║╚██████╔╝  ║
║  {red} ╚═════╝╚═╝  ╚═╝{cyan}     ╚══════╝ ╚═════╝ ╚═╝     ╚═╝      ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝   ║
║                                                                              ║
║  {yellow}CVE-2026-41940 Vulnerability Scanner{cyan}                                       ║
║  {yellow}cPanel & WHM Authentication Bypass Detector{cyan}                                 ║
║                                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║  {green}CVE ID    :{white} {cve_id}{cyan}                                                      ║
║  {green}CVSS Score :{white} {cvss}{cyan}                                              ║
║  {green}CWE       :{white} {cwe}{cyan}               ║
║  {green}Version   :{white} {ver}{cyan}                                                       ║
║                                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║  {magenta}Created by :{white} {creator}{cyan}                                                   ║
║  {magenta}Contact    :{white} {email}{cyan}                                     ║
║                                                                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║  {yellow}For authorized security assessment only.{cyan}                                      ║
║  {yellow}Only scan systems you own or have permission to test.{cyan}                          ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝{reset}
""".format(
        cyan=Fore.CYAN,
        red=Fore.RED,
        yellow=Fore.YELLOW,
        green=Fore.GREEN,
        white=Fore.WHITE,
        magenta=Fore.MAGENTA,
        reset=Style.RESET_ALL,
        cve_id=CVE_ID,
        cvss=CVSS_SCORE,
        cwe=CWE_ID,
        ver=VERSION,
        creator=CREATOR,
        email=CREATOR_EMAIL,
    )

    print(splash)

    # Animated loading bar
    bar_width = 60
    print(f"{Fore.CYAN}  Initializing scanner modules...{Style.RESET_ALL}")
    print(f"  [{Fore.GREEN}", end="", flush=True)
    for i in range(bar_width):
        time.sleep(0.02)
        print("█", end="", flush=True)
    print(f"{Style.RESET_ALL}] {Fore.GREEN}READY{Style.RESET_ALL}")
    print()


# ---------------------------------------------------------------------------
# Utility Functions
# ---------------------------------------------------------------------------
def safe_print(msg, color=Fore.WHITE):
    """Thread-safe print with color."""
    with print_lock:
        print(f"{color}{msg}{Style.RESET_ALL}")


def parse_cpanel_version(version_string):
    """
    Parse a cPanel version string into a tuple for comparison.
    Examples: '11.110.0.97' -> (11, 110, 0, 97)
    """
    try:
        parts = [int(p) for p in version_string.strip().split(".")]
        return tuple(parts)
    except (ValueError, AttributeError):
        return None


def get_tier_from_version(version_string):
    """
    Extract the tier number from a cPanel version string.
    The tier is the second component: e.g. '11.110.0.97' -> 110
    """
    parsed = parse_cpanel_version(version_string)
    if parsed and len(parsed) >= 2:
        return parsed[1]
    return None


def is_version_vulnerable(version_string):
    """
    Determine if a given cPanel version is vulnerable to CVE-2026-41940.
    Returns: (is_vulnerable: bool, reason: str)
    """
    parsed = parse_cpanel_version(version_string)
    if not parsed or len(parsed) < 4:
        return None, f"Could not parse version: {version_string}"

    tier = parsed[1]

    # All versions after 11.40 are potentially vulnerable
    if parsed[0] == 11 and tier <= 40:
        return False, "Version is before affected range (pre-11.40)"

    # Check if this tier has a known patch
    if tier in PATCHED_VERSIONS:
        patched = parse_cpanel_version(PATCHED_VERSIONS[tier])
        if patched and parsed >= patched:
            return False, f"Version {version_string} is patched (patched at {PATCHED_VERSIONS[tier]})"
        else:
            return True, f"Version {version_string} is VULNERABLE (patch available: {PATCHED_VERSIONS[tier]})"

    # If the tier is higher than our known patched tiers, it might be patched
    max_patched_tier = max(PATCHED_VERSIONS.keys())
    if tier > max_patched_tier:
        # Likely a newer tier that includes the fix
        return False, f"Version {version_string} is in tier {tier} which is newer than highest patched tier ({max_patched_tier})"

    # Tiers between 40 and the lowest patched tier (110) that aren't in our list
    if 40 < tier < min(PATCHED_VERSIONS.keys()):
        return True, f"Version {version_string} is VULNERABLE (tier {tier} has no known patch release)"

    return None, f"Version {version_string} - vulnerability status unknown"


def build_session():
    """Build a requests.Session with retry logic and common headers."""
    session = requests.Session()

    retry_strategy = Retry(
        total=3,
        backoff_factor=0.5,
        status_forcelist=[429, 500, 502, 503, 504],
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    session.headers.update({
        "User-Agent": "cVE-2026-41940-Scanner/1.2 (Security Assessment Tool)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Connection": "close",
    })

    # Suppress SSL warnings for self-signed certs (common on cPanel)
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    session.verify = False

    return session


# ---------------------------------------------------------------------------
# Scanner Core
# ---------------------------------------------------------------------------
class CPanelScanner:
    """Main scanner class for CVE-2026-41940 detection."""

    def __init__(self, target, ports=None, timeout=CONNECT_TIMEOUT, verbose=False):
        self.target = target
        self.ports = ports or list(DEFAULT_PORTS.values())
        self.timeout = timeout
        self.verbose = verbose
        self.session = build_session()
        self.results = {
            "target": target,
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "cve": CVE_ID,
            "is_cpanel": False,
            "version_detected": None,
            "is_vulnerable": None,
            "vulnerability_reason": None,
            "crlf_injection_probe": None,
            "open_ports": [],
            "findings": [],
            "remediation": [],
        }

    def _log(self, msg, level="INFO"):
        """Log a message with timestamp."""
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        color_map = {
            "INFO": Fore.CYAN,
            "OK": Fore.GREEN,
            "WARN": Fore.YELLOW,
            "VULN": Fore.RED + Style.BRIGHT,
            "SAFE": Fore.GREEN + Style.BRIGHT,
            "ERROR": Fore.RED,
            "DEBUG": Fore.WHITE,
        }
        color = color_map.get(level, Fore.WHITE)
        if level == "DEBUG" and not self.verbose:
            return
        safe_print(f"  [{ts}] [{level}] {msg}", color)

    def _make_url(self, port, path="/", use_https=None):
        """Construct a URL for the target."""
        if use_https is None:
            use_https = port in (DEFAULT_PORTS["cpanel_https"], DEFAULT_PORTS["whm_https"])
        scheme = "https" if use_https else "http"
        return f"{scheme}://{self.target}:{port}{path}"

    def detect_open_ports(self):
        """Probe common cPanel/WHM ports to find accessible services."""
        self._log("Probing cPanel/WHM ports...")

        import socket
        for port in self.ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((self.target, port))
                if result == 0:
                    port_label = ""
                    for name, p in DEFAULT_PORTS.items():
                        if p == port:
                            port_label = f" ({name})"
                            break
                    self._log(f"Port {port}{port_label}: OPEN", "OK")
                    self.results["open_ports"].append(port)
                sock.close()
            except (socket.gaierror, socket.timeout, OSError) as e:
                self._log(f"Port {port}: unreachable ({e})", "DEBUG")

        if not self.results["open_ports"]:
            self._log("No cPanel/WHM ports found open.", "WARN")
        return self.results["open_ports"]

    def detect_cpanel(self):
        """Determine if the target is running cPanel/WHM by inspecting HTTP responses."""
        self._log("Identifying cPanel/WHM services...")

        for port in self.results["open_ports"]:
            for use_https in [True, False]:
                try:
                    url = self._make_url(port, "/", use_https)
                    resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)

                    # Check response headers
                    for header_name, header_value in resp.headers.items():
                        header_lower = header_name.lower()
                        for indicator in CPANEL_HEADERS:
                            if indicator in header_lower or indicator in header_value.lower():
                                self._log(f"cPanel indicator found in header: {header_name}: {header_value}", "OK")
                                self.results["is_cpanel"] = True
                                break

                    # Check page content for cPanel fingerprints
                    body_lower = resp.text.lower()
                    cpanel_fingerprints = [
                        "cpanel", "whm", "web host manager", "cpsrvd",
                        "cpanel_api", "cpsess", "cpanel_login",
                        "webpros", "wp squared",
                    ]
                    for fp in cpanel_fingerprints:
                        if fp in body_lower:
                            self._log(f"cPanel fingerprint found in body: '{fp}'", "OK")
                            self.results["is_cpanel"] = True
                            break

                    if self.results["is_cpanel"]:
                        return True

                except requests.RequestException:
                    continue

        if not self.results["is_cpanel"]:
            self._log("Target does not appear to be running cPanel/WHM.", "WARN")
        return self.results["is_cpanel"]

    def detect_version(self):
        """
        Attempt to detect the cPanel version through multiple methods:
        1. HTTP response headers (cpsrvd version header)
        2. Known API endpoints
        3. Page content parsing (login page, etc.)
        """
        self._log("Attempting cPanel version detection...")

        # Method 1: Check HTTP headers across all open ports
        for port in self.results["open_ports"]:
            for use_https in [True, False]:
                try:
                    url = self._make_url(port, "/", use_https)
                    resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)

                    # Server header often contains cpsrvd version
                    server_header = resp.headers.get("Server", "")
                    # Pattern: cpsrvd/11.xxx  or  cPanel/11.xxx
                    version_match = re.search(r'(?:cpsrvd|cPanel)[/\s]+(\d+\.\d+\.\d+\.\d+)', server_header, re.IGNORECASE)
                    if version_match:
                        ver = version_match.group(1)
                        self._log(f"Version detected from Server header: {ver}", "OK")
                        self.results["version_detected"] = ver
                        return ver

                    # X-cPanel-Header or similar
                    for h_name, h_val in resp.headers.items():
                        v_match = re.search(r'(\d{2}\.\d{3}\.\d+\.\d+)', h_val)
                        if v_match:
                            ver = "11." + v_match.group(1)
                            self._log(f"Version detected from header {h_name}: {ver}", "OK")
                            self.results["version_detected"] = ver
                            return ver

                except requests.RequestException:
                    continue

        # Method 2: Try API endpoints
        for port in self.results["open_ports"]:
            for endpoint in VERSION_ENDPOINTS:
                for use_https in [True, False]:
                    try:
                        url = self._make_url(port, endpoint, use_https)
                        resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)

                        # Parse JSON response for version
                        try:
                            data = resp.json()
                            for key in ["version", "cpanel_version", "server_version"]:
                                if key in data:
                                    ver = str(data[key])
                                    if re.match(r'\d+\.\d+\.\d+\.\d+', ver):
                                        self._log(f"Version detected from API ({key}): {ver}", "OK")
                                        self.results["version_detected"] = ver
                                        return ver
                        except (json.JSONDecodeError, ValueError):
                            pass

                        # Parse HTML for version strings
                        # Pattern: "11.110.0.97" or similar in page source
                        version_matches = re.findall(r'(?:version[^=]*=[^>]*?|cpanel[_-]?version[^\d]*?)(\d{2}\.\d{3}\.\d+\.\d+)', resp.text, re.IGNORECASE)
                        if version_matches:
                            ver = "11." + version_matches[0]
                            self._log(f"Version detected from page content: {ver}", "OK")
                            self.results["version_detected"] = ver
                            return ver

                        # Broader pattern
                        version_matches = re.findall(r'(\d{2}\.\d{3}\.\d+\.\d+)', resp.text)
                        for vm in version_matches:
                            tier = int(vm.split(".")[0])
                            if 100 <= tier <= 200:
                                ver = "11." + vm
                                self._log(f"Version detected from content pattern: {ver}", "OK")
                                self.results["version_detected"] = ver
                                return ver

                    except requests.RequestException:
                        continue

        # Method 3: Check login page source
        for port in self.results["open_ports"]:
            try:
                url = self._make_url(port, "/login/", True)
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)

                # cPanel login pages often include version in meta tags or JS variables
                # Look for patterns like: "version":"11.110.0.97" or version=11.110.0.97
                patterns = [
                    r'"version"\s*:\s*"(\d+\.\d+\.\d+\.\d+)"',
                    r'version\s*=\s*["\'](\d+\.\d+\.\d+\.\d+)["\']',
                    r'cpanel_version\s*=\s*["\'](\d+\.\d+\.\d+\.\d+)["\']',
                    r'CPANEL_VERSION\s*=\s*["\'](\d+\.\d+\.\d+\.\d+)["\']',
                    r'(\d{2}\.\d{3}\.\d+\.\d+)',
                ]
                for pattern in patterns:
                    match = re.search(pattern, resp.text)
                    if match:
                        ver = match.group(1)
                        if not ver.startswith("11."):
                            ver = "11." + ver
                        self._log(f"Version detected from login page: {ver}", "OK")
                        self.results["version_detected"] = ver
                        return ver

            except requests.RequestException:
                continue

        self._log("Could not determine cPanel version automatically.", "WARN")
        return None

    def probe_crlf_injection(self):
        """
        Probe for the CRLF injection vulnerability surface in the cPanel
        session handling. This test sends carefully crafted requests to the
        login endpoint to detect if the server's session handling is
        susceptible to CRLF injection WITHOUT actually exploiting it.

        The vulnerability works by:
        1. An unauthenticated user initiates a login flow, creating a
           pre-authentication session file on the server.
        2. The attacker sends a request with CRLF characters (%0d%0a)
           injected into parameters that get written to the session file.
        3. When cpsrvd re-reads the session file, it interprets the
           injected CRLF-delimited lines as valid session directives.

        This probe checks if the login endpoint accepts and reflects
        CRLF-injected input in a way consistent with the vulnerability,
        without completing the authentication bypass.
        """
        self._log("Probing CRLF injection surface in session handling...")

        crlf_indicators = []
        test_payloads = [
            # CRLF in the 'user' parameter of login
            ("user", "test%0d%0asession_data:injected"),
            # CRLF in the 'goto_uri' parameter
            ("goto_uri", "/%0d%0aX-Injected: true"),
            # CRLF in custom session cookie name
            ("cpsession", "test%0d%0aX-Session-Inject: vulnerable"),
        ]

        for port in self.results["open_ports"]:
            for endpoint in SESSION_PROBE_ENDPOINTS:
                for use_https in [True, False]:
                    url = self._make_url(port, endpoint, use_https)

                    # Baseline request (normal)
                    try:
                        baseline_resp = self.session.get(
                            url,
                            timeout=self.timeout,
                            allow_redirects=False,
                        )
                    except requests.RequestException:
                        continue

                    # Probing requests with CRLF payloads
                    for param_name, payload in test_payloads:
                        try:
                            # Send as GET with query parameter
                            probe_url = f"{url}&{param_name}={payload}" if "?" in url else f"{url}?{param_name}={payload}"
                            probe_resp = self.session.get(
                                probe_url,
                                timeout=self.timeout,
                                allow_redirects=False,
                            )

                            # Analyze response for CRLF injection indicators
                            analysis = self._analyze_crlf_response(
                                baseline_resp, probe_resp, param_name, payload
                            )
                            if analysis:
                                crlf_indicators.append(analysis)

                            # Also try as POST
                            post_resp = self.session.post(
                                url,
                                data={param_name: payload.replace("%0d%0a", "\r\n")},
                                timeout=self.timeout,
                                allow_redirects=False,
                            )
                            analysis = self._analyze_crlf_response(
                                baseline_resp, post_resp, param_name, payload
                            )
                            if analysis:
                                crlf_indicators.append(analysis)

                        except requests.RequestException:
                            continue

        # Evaluate findings
        if crlf_indicators:
            # Deduplicate findings
            unique_findings = []
            seen = set()
            for indicator in crlf_indicators:
                key = f"{indicator['endpoint']}:{indicator['param']}"
                if key not in seen:
                    seen.add(key)
                    unique_findings.append(indicator)

            self.results["crlf_injection_probe"] = unique_findings

            # High confidence if multiple indicators found
            high_confidence = [f for f in unique_findings if f.get("confidence") == "HIGH"]
            medium_confidence = [f for f in unique_findings if f.get("confidence") == "MEDIUM"]

            if high_confidence:
                self._log("HIGH CONFIDENCE: CRLF injection indicators detected!", "VULN")
                for finding in high_confidence:
                    self._log(f"  -> {finding['description']}", "VULN")
            elif medium_confidence:
                self._log("MEDIUM CONFIDENCE: Possible CRLF injection surface detected.", "WARN")
                for finding in medium_confidence:
                    self._log(f"  -> {finding['description']}", "WARN")
            else:
                self._log("LOW CONFIDENCE: Minor CRLF injection indicators detected.", "INFO")
                for finding in unique_findings:
                    self._log(f"  -> {finding['description']}", "INFO")
        else:
            self._log("No CRLF injection indicators detected in session handling.", "OK")
            self.results["crlf_injection_probe"] = []

        return self.results["crlf_injection_probe"]

    def _analyze_crlf_response(self, baseline, probe, param_name, payload):
        """
        Analyze the difference between a baseline and a probe response
        to identify CRLF injection indicators.
        """
        indicators = []

        # Check 1: Different HTTP status code
        if baseline.status_code != probe.status_code:
            # If the probe returns a different status (especially 302 with unusual Location)
            if probe.status_code in (301, 302, 303, 307, 308):
                location = probe.headers.get("Location", "")
                # Check if CRLF characters leaked into the Location header
                if "\r" in location or "\n" in location or "injected" in location.lower():
                    indicators.append({
                        "type": "HEADER_INJECTION",
                        "confidence": "HIGH",
                        "description": f"CRLF characters reflected in Location header via param '{param_name}'",
                        "param": param_name,
                        "endpoint": probe.url,
                    })

        # Check 2: Response body differences indicating session manipulation
        if probe.text and baseline.text:
            # Look for error messages indicating session file corruption or parsing
            session_error_patterns = [
                r"session\s+(file|data|error)",
                r"cpsrvd.*error",
                r"internal\s+server\s+error",
                r"session.*corrupt",
                r"invalid.*session",
            ]
            for pattern in session_error_patterns:
                if re.search(pattern, probe.text, re.IGNORECASE) and not re.search(pattern, baseline.text, re.IGNORECASE):
                    indicators.append({
                        "type": "SESSION_ERROR",
                        "confidence": "MEDIUM",
                        "description": f"Session-related error triggered by CRLF payload in param '{param_name}'",
                        "param": param_name,
                        "endpoint": probe.url,
                    })
                    break

        # Check 3: Unusual header reflection
        for header_name, header_value in probe.headers.items():
            if "injected" in header_value.lower() or "vulnerable" in header_value.lower():
                indicators.append({
                    "type": "HEADER_REFLECTION",
                    "confidence": "HIGH",
                    "description": f"CRLF payload content reflected in response header '{header_name}' via param '{param_name}'",
                    "param": param_name,
                    "endpoint": probe.url,
                })
                break

        # Check 4: Set-Cookie anomalies
        baseline_cookies = set(c for c in baseline.headers.get("Set-Cookie", "").split(","))
        probe_cookies = set(c for c in probe.headers.get("Set-Cookie", "").split(","))
        new_cookies = probe_cookies - baseline_cookies
        for cookie in new_cookies:
            if "\r" in cookie or "\n" in cookie or "injected" in cookie.lower():
                indicators.append({
                    "type": "COOKIE_INJECTION",
                    "confidence": "HIGH",
                    "description": f"CRLF characters reflected in Set-Cookie via param '{param_name}'",
                    "param": param_name,
                    "endpoint": probe.url,
                })
                break

        # If no specific indicators but status differs, add low-confidence finding
        if not indicators and baseline.status_code != probe.status_code:
            indicators.append({
                "type": "STATUS_DIFFERENCE",
                "confidence": "LOW",
                "description": f"Different response status ({baseline.status_code} vs {probe.status_code}) when CRLF payload sent via '{param_name}'",
                "param": param_name,
                "endpoint": probe.url,
            })

        # Return first indicator if found (most significant)
        return indicators[0] if indicators else None

    def check_security_headers(self):
        """Check for security-related HTTP headers that may mitigate the vulnerability."""
        self._log("Checking security headers...")

        security_headers = {
            "X-Frame-Options": "clickjacking protection",
            "X-Content-Type-Options": "MIME sniffing protection",
            "Strict-Transport-Security": "HTTPS enforcement (HSTS)",
            "Content-Security-Policy": "content injection protection",
            "X-XSS-Protection": "XSS filtering",
        }

        for port in self.results["open_ports"]:
            try:
                url = self._make_url(port, "/", True)
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)

                missing = []
                present = []
                for header, description in security_headers.items():
                    if header.lower() in {k.lower(): v for k, v in resp.headers.items()}:
                        present.append((header, description))
                    else:
                        missing.append((header, description))

                for h, d in present:
                    self._log(f"Security header present: {h} ({d})", "OK")
                for h, d in missing:
                    self._log(f"Security header missing: {h} ({d})", "WARN")

                if missing:
                    self.results["findings"].append({
                        "type": "MISSING_SECURITY_HEADERS",
                        "severity": "LOW",
                        "description": f"Missing security headers: {', '.join(h for h, _ in missing)}",
                    })
                break  # Only check once
            except requests.RequestException:
                continue

    def scan(self):
        """Run the full vulnerability scan."""
        self._log(f"Starting scan against: {self.target}")
        self._log(f"Scan started at: {self.results['scan_date']}")

        # Step 1: Port probing
        self.detect_open_ports()
        if not self.results["open_ports"]:
            self._log("No cPanel/WHM ports are accessible. Scan cannot continue.", "ERROR")
            self._generate_report()
            return self.results

        # Step 2: cPanel identification
        if not self.detect_cpanel():
            self._log("Target does not appear to be cPanel/WHM.", "WARN")
            self._generate_report()
            return self.results

        # Step 3: Version detection
        version = self.detect_version()

        # Step 4: Version-based vulnerability assessment
        if version:
            self._log(f"Detected cPanel version: {version}", "INFO")
            is_vuln, reason = is_version_vulnerable(version)
            self.results["version_detected"] = version
            self.results["is_vulnerable"] = is_vuln
            self.results["vulnerability_reason"] = reason

            if is_vuln is True:
                self._log(f"VULNERABLE: {reason}", "VULN")
            elif is_vuln is False:
                self._log(f"SAFE: {reason}", "SAFE")
            else:
                self._log(f"UNKNOWN: {reason}", "WARN")
        else:
            self._log("Version could not be determined. Proceeding with behavioral probe.", "WARN")
            # Without version info, the CRLF probe becomes more important
            self.results["findings"].append({
                "type": "VERSION_UNDETECTED",
                "severity": "MEDIUM",
                "description": "cPanel version could not be determined. Version-based assessment is not possible.",
            })

        # Step 5: CRLF injection behavioral probe
        self.probe_crlf_injection()

        # Step 6: Security header check
        self.check_security_headers()

        # Step 7: Final determination
        self._determine_vulnerability()

        # Step 8: Generate report
        self._generate_report()

        return self.results

    def _determine_vulnerability(self):
        """Make final vulnerability determination based on all collected evidence."""
        # If version check was conclusive
        if self.results["is_vulnerable"] is True:
            self.results["remediation"] = self._get_remediation()
            return

        # If version says safe but CRLF probe found issues
        if self.results["is_vulnerable"] is False:
            crlf_findings = self.results.get("crlf_injection_probe", [])
            high_confidence = [f for f in crlf_findings if f.get("confidence") == "HIGH"]
            if high_confidence:
                self.results["is_vulnerable"] = True
                self.results["vulnerability_reason"] = (
                    "Version appears patched, but CRLF injection indicators were detected. "
                    "The patch may not be effective or there may be a variant."
                )
                self.results["remediation"] = self._get_remediation()

        # If version was undetermined, rely on CRLF probe
        if self.results["is_vulnerable"] is None:
            crlf_findings = self.results.get("crlf_injection_probe", [])
            high_confidence = [f for f in crlf_findings if f.get("confidence") == "HIGH"]
            medium_confidence = [f for f in crlf_findings if f.get("confidence") == "MEDIUM"]

            if high_confidence:
                self.results["is_vulnerable"] = True
                self.results["vulnerability_reason"] = (
                    "CRLF injection indicators with HIGH confidence detected in session handling. "
                    "This strongly suggests the vulnerability is present."
                )
                self.results["remediation"] = self._get_remediation()
            elif medium_confidence:
                self.results["is_vulnerable"] = "LIKELY"
                self.results["vulnerability_reason"] = (
                    "CRLF injection indicators with MEDIUM confidence detected. "
                    "Manual verification is recommended."
                )
                self.results["remediation"] = self._get_remediation()

        if not self.results["remediation"]:
            self.results["remediation"] = self._get_remediation()

    def _get_remediation(self):
        """Return remediation recommendations."""
        version = self.results.get("version_detected")
        tier = get_tier_from_version(version) if version else None

        remediation = [
            "1. UPGRADE IMMEDIATELY to a patched cPanel version:",
        ]

        if tier and tier in PATCHED_VERSIONS:
            remediation.append(f"   - Your tier ({tier}): Upgrade to version {PATCHED_VERSIONS[tier]} or later")
        else:
            for t, v in sorted(PATCHED_VERSIONS.items()):
                remediation.append(f"   - Tier {t}: {v} or later")

        remediation.extend([
            "2. RESTRICT ACCESS: Block external access to cPanel/WHM ports (2082-2083, 2086-2087) using a firewall.",
            "3. ENABLE VPN-ONLY ACCESS: Allow cPanel/WHM access only from trusted IP addresses or via VPN.",
            "4. ROTATE CREDENTIALS: If the system was exposed, rotate all cPanel account passwords and API tokens.",
            "5. AUDIT LOGS: Check cPanel access logs for signs of unauthorized access (check /usr/local/cpanel/logs/access_log).",
            "6. MONITOR: Implement monitoring for the CISA Known Exploited Vulnerabilities catalog compliance.",
            "7. CISA KEV: This CVE is in CISA's Known Exploited Vulnerabilities catalog (BOD 22-01). Federal agencies must remediate.",
        ])

        return remediation

    def _generate_report(self):
        """Generate a formatted scan report to console."""
        print()
        print(f"{Fore.CYAN}{'='*74}")
        print(f"  SCAN REPORT - {CVE_ID}")
        print(f"{'='*74}{Style.RESET_ALL}")
        print()

        # Target info
        print(f"  {Fore.WHITE}Target          : {self.results['target']}")
        print(f"  Scan Date       : {self.results['scan_date']}")
        print(f"  Open Ports      : {', '.join(str(p) for p in self.results['open_ports']) or 'None detected'}")
        print(f"  cPanel Detected : {'Yes' if self.results['is_cpanel'] else 'No'}")
        print(f"  Version         : {self.results['version_detected'] or 'Not determined'}")
        print()

        # Vulnerability status
        vuln_status = self.results.get("is_vulnerable")
        if vuln_status is True:
            status_color = Fore.RED + Style.BRIGHT
            status_text = "VULNERABLE"
        elif vuln_status == "LIKELY":
            status_color = Fore.YELLOW + Style.BRIGHT
            status_text = "LIKELY VULNERABLE"
        elif vuln_status is False:
            status_color = Fore.GREEN + Style.BRIGHT
            status_text = "NOT VULNERABLE"
        else:
            status_color = Fore.YELLOW
            status_text = "UNKNOWN"

        print(f"  {Fore.WHITE}Vulnerability Status : {status_color}{status_text}{Style.RESET_ALL}")
        if self.results.get("vulnerability_reason"):
            print(f"  {Fore.WHITE}Reason               : {self.results['vulnerability_reason']}")
        print()

        # CRLF probe results
        crlf_results = self.results.get("crlf_injection_probe", [])
        if crlf_results:
            print(f"  {Fore.YELLOW}CRLF Injection Probe Findings:{Style.RESET_ALL}")
            for finding in crlf_results:
                confidence = finding.get("confidence", "LOW")
                conf_color = Fore.RED if confidence == "HIGH" else Fore.YELLOW if confidence == "MEDIUM" else Fore.WHITE
                print(f"    {conf_color}[{confidence}] {finding['description']}{Style.RESET_ALL}")
            print()

        # Other findings
        if self.results.get("findings"):
            print(f"  {Fore.YELLOW}Additional Findings:{Style.RESET_ALL}")
            for finding in self.results["findings"]:
                sev = finding.get("severity", "INFO")
                print(f"    [{sev}] {finding['description']}")
            print()

        # Remediation
        if self.results.get("remediation"):
            print(f"  {Fore.GREEN}Remediation Recommendations:{Style.RESET_ALL}")
            for step in self.results["remediation"]:
                print(f"    {Fore.GREEN}{step}{Style.RESET_ALL}")
            print()

        print(f"{Fore.CYAN}{'='*74}")
        print(f"  Scanner by {CREATOR} | {CREATOR_EMAIL}")
        print(f"{'='*74}{Style.RESET_ALL}")
        print()


# ---------------------------------------------------------------------------
# Batch Scanner
# ---------------------------------------------------------------------------
class BatchScanner:
    """Scan multiple targets from a file."""

    def __init__(self, targets_file, ports=None, timeout=CONNECT_TIMEOUT, verbose=False, output_file=None):
        self.targets_file = targets_file
        self.ports = ports
        self.timeout = timeout
        self.verbose = verbose
        self.output_file = output_file
        self.results = []

    def load_targets(self):
        """Load targets from file (one per line)."""
        targets = []
        try:
            with open(self.targets_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    # Support CIDR notation
                    if "/" in line:
                        try:
                            network = ipaddress.ip_network(line, strict=False)
                            for host in network.hosts():
                                targets.append(str(host))
                        except ValueError:
                            safe_print(f"Invalid CIDR notation: {line}", "WARN")
                    else:
                        targets.append(line)
        except FileNotFoundError:
            safe_print(f"Targets file not found: {self.targets_file}", "ERROR")
            sys.exit(1)
        return targets

    def scan_all(self):
        """Scan all targets."""
        targets = self.load_targets()
        safe_print(f"Loaded {len(targets)} target(s) from {self.targets_file}")

        for i, target in enumerate(targets, 1):
            safe_print(f"\n{Fore.CYAN}[*] Scanning target {i}/{len(targets)}: {target}")
            scanner = CPanelScanner(
                target=target,
                ports=self.ports,
                timeout=self.timeout,
                verbose=self.verbose,
            )
            result = scanner.scan()
            self.results.append(result)

        # Save results
        if self.output_file:
            self._save_results()

        # Print summary
        self._print_summary()

    def _save_results(self):
        """Save scan results to JSON file."""
        output = {
            "scanner": CVE_ID,
            "version": VERSION,
            "creator": CREATOR,
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "results": self.results,
        }
        try:
            with open(self.output_file, "w") as f:
                json.dump(output, f, indent=2, default=str)
            safe_print(f"Results saved to: {self.output_file}", "OK")
        except IOError as e:
            safe_print(f"Failed to save results: {e}", "ERROR")

    def _print_summary(self):
        """Print a summary of all scan results."""
        print()
        print(f"{Fore.CYAN}{'='*74}")
        print(f"  BATCH SCAN SUMMARY - {CVE_ID}")
        print(f"{'='*74}{Style.RESET_ALL}")
        print()

        vulnerable = []
        likely_vulnerable = []
        safe = []
        unknown = []

        for r in self.results:
            status = r.get("is_vulnerable")
            if status is True:
                vulnerable.append(r["target"])
            elif status == "LIKELY":
                likely_vulnerable.append(r["target"])
            elif status is False:
                safe.append(r["target"])
            else:
                unknown.append(r["target"])

        print(f"  Total Targets    : {len(self.results)}")
        print(f"  {Fore.RED}Vulnerable        : {len(vulnerable)}{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}Likely Vulnerable : {len(likely_vulnerable)}{Style.RESET_ALL}")
        print(f"  {Fore.GREEN}Not Vulnerable    : {len(safe)}{Style.RESET_ALL}")
        print(f"  {Fore.WHITE}Unknown           : {len(unknown)}{Style.RESET_ALL}")
        print()

        if vulnerable:
            print(f"  {Fore.RED}Vulnerable Targets:{Style.RESET_ALL}")
            for t in vulnerable:
                print(f"    {Fore.RED}- {t}{Style.RESET_ALL}")
            print()

        if likely_vulnerable:
            print(f"  {Fore.YELLOW}Likely Vulnerable Targets:{Style.RESET_ALL}")
            for t in likely_vulnerable:
                print(f"    {Fore.YELLOW}- {t}{Style.RESET_ALL}")
            print()

        print(f"{Fore.CYAN}{'='*74}")
        print(f"  Scanner by {CREATOR} | {CREATOR_EMAIL}")
        print(f"{'='*74}{Style.RESET_ALL}")


# ---------------------------------------------------------------------------
# Main Entry Point
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description=f"{CVE_ID} cPanel & WHM Authentication Bypass Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  Scan a single target:
    python {sys.argv[0]} -t 192.168.1.100

  Scan with custom ports:
    python {sys.argv[0]} -t 192.168.1.100 -p 2083,2087

  Scan multiple targets from file:
    python {sys.argv[0]} -f targets.txt -o results.json

  Scan a CIDR range:
    python {sys.argv[0]} -f targets.txt  (file contains: 192.168.1.0/24)

  Verbose mode:
    python {sys.argv[0]} -t 192.168.1.100 -v

Creator: {CREATOR} ({CREATOR_EMAIL})
        """,
    )

    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "-t", "--target",
        help="Single target host (IP or hostname)",
    )
    target_group.add_argument(
        "-f", "--file",
        help="File with targets (one per line, supports CIDR notation)",
    )

    parser.add_argument(
        "-p", "--ports",
        help="Comma-separated list of ports to scan (default: 2082,2083,2086,2087)",
        default=None,
    )
    parser.add_argument(
        "-o", "--output",
        help="Output JSON file for scan results",
        default=None,
    )
    parser.add_argument(
        "--timeout",
        help="Connection timeout in seconds (default: 10)",
        type=int,
        default=CONNECT_TIMEOUT,
    )
    parser.add_argument(
        "-v", "--verbose",
        help="Enable verbose output",
        action="store_true",
    )
    parser.add_argument(
        "--no-splash",
        help="Skip splash screen",
        action="store_true",
    )

    args = parser.parse_args()

    # Show splash screen
    if not args.no_splash:
        show_splash()

    # Parse ports
    ports = None
    if args.ports:
        try:
            ports = [int(p.strip()) for p in args.ports.split(",")]
        except ValueError:
            print(f"{Fore.RED}[!] Invalid port specification. Use comma-separated integers.{Style.RESET_ALL}")
            sys.exit(1)
    else:
        ports = list(DEFAULT_PORTS.values())

    # Run scan
    if args.target:
        # Single target
        safe_print(f"{Fore.CYAN}[*] Target: {args.target}")
        safe_print(f"{Fore.CYAN}[*] Ports: {', '.join(str(p) for p in ports)}")
        safe_print(f"{Fore.CYAN}[*] Timeout: {args.timeout}s")
        print()

        scanner = CPanelScanner(
            target=args.target,
            ports=ports,
            timeout=args.timeout,
            verbose=args.verbose,
        )
        results = scanner.scan()

        # Save to file if requested
        if args.output:
            output = {
                "scanner": CVE_ID,
                "version": VERSION,
                "creator": CREATOR,
                "scan_date": datetime.now(timezone.utc).isoformat(),
                "results": [results],
            }
            try:
                with open(args.output, "w") as f:
                    json.dump(output, f, indent=2, default=str)
                safe_print(f"Results saved to: {args.output}", "OK")
            except IOError as e:
                safe_print(f"Failed to save results: {e}", "ERROR")

    elif args.file:
        # Batch scan
        batch = BatchScanner(
            targets_file=args.file,
            ports=ports,
            timeout=args.timeout,
            verbose=args.verbose,
            output_file=args.output,
        )
        batch.scan_all()


if __name__ == "__main__":
    main()
