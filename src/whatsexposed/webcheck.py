"""webcheck: a minimal, opt-in HTTP/TLS hygiene report for a site you own.

What it is NOT: a vulnerability scanner. It makes at most TWO requests (an ownership-proof file and one page),
follows no redirects, probes no paths, crawls nothing, fuzzes nothing and tests no application logic.

Safety design (see reviews/codex_webcheck_answer.md and BACKLOG.md):
  * https only, default port only, hostnames only (no IP literals, no credentials in the URL);
  * the name is resolved ONCE, every address must be public, and the connection goes to that validated
    address (the HTTP client never resolves again), so DNS rebinding cannot swap the target;
  * redirects are reported, never followed; proxies are ignored; response size, time and header sizes are capped;
  * an expiring token file served by the site, plus an explicit --confirm-authorized flag, gate every scan.
    Control of a web root is NOT legal permission: only scan sites you are authorised to test.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from . import __version__
from .models import SEVERITIES, Finding, sev_rank

PROOF_PATH = "/.well-known/whatsexposed-verify.txt"
PROOF_MAX_AGE = 24 * 3600
PROOF_MAX_BYTES = 1024
MAX_BODY = 512 * 1024
USER_AGENT = "whatsexposed-webcheck/%s (authorized self-scan)" % __version__

NOT_ASSESSED = [
    "Which TLS protocol versions and ciphers the server accepts (only the one negotiated connection is observed)",
    "Certificate revocation status",
    "Whether plain HTTP redirects to HTTPS (no http:// request is made)",
    "Redirect targets (redirects are reported, not followed)",
    "Any other page, anything behind a login, and third-party resources (none are fetched)",
    "Application vulnerabilities such as injection or broken access control (this tool does not test for them)",
]


class WebcheckError(Exception):
    """Base class: the scan was refused or could not proceed."""


class UrlRejected(WebcheckError):
    pass


class AddressRejected(WebcheckError):
    pass


class ProofFailed(WebcheckError):
    pass


class FetchFailed(WebcheckError):
    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


# ------------------------------------------------------------------ target and address validation
_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_TEREDO = ipaddress.ip_network("2001::/32")


def parse_target(url: str) -> Tuple[str, str]:
    """Return (ascii_host, path). Query strings and fragments are dropped on purpose."""
    parts = urlsplit(url.strip())
    if parts.scheme != "https":
        raise UrlRejected("only https:// URLs are accepted")
    if parts.username or parts.password:
        raise UrlRejected("credentials in the URL are not accepted")
    host = parts.hostname
    if not host:
        raise UrlRejected("URL has no hostname")
    try:
        port = parts.port
    except ValueError:
        raise UrlRejected("invalid port")
    if port not in (None, 443):
        raise UrlRejected("only the default HTTPS port (443) is allowed")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise UrlRejected("invalid hostname")
    is_ip = True
    try:
        ipaddress.ip_address(ascii_host)
    except ValueError:
        is_ip = False
    if is_ip:
        raise UrlRejected("IP addresses are not accepted; use the site's hostname")
    if not _HOST_RE.match(ascii_host):
        raise UrlRejected("hostname is not a valid public domain name")
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if re.search(r"[\x00-\x20\x7f]", path):
        raise UrlRejected("path contains whitespace or control characters")
    return ascii_host, path


def address_allowed(ip: Any) -> bool:
    """True only for globally routable unicast addresses (fails closed on anything unparseable)."""
    try:
        if isinstance(ip, str):
            ip = ipaddress.ip_address(ip.split("%")[0])
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.ipv4_mapped is not None:
                return address_allowed(ip.ipv4_mapped)
            if ip.sixtofour is not None or ip in _NAT64 or ip in _TEREDO:
                return False  # these embed IPv4 addresses that could be private
        return bool(ip.is_global) and not ip.is_multicast
    except ValueError:
        return False


def resolve_public(host: str, resolver: Callable[..., Any] = socket.getaddrinfo) -> List[str]:
    """Resolve once; refuse unless EVERY returned address is public (no 'pick the safe one' games)."""
    try:
        infos = resolver(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise AddressRejected("DNS resolution failed (%s)" % type(exc).__name__)
    ips: List[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise AddressRejected("hostname did not resolve to any address")
    if any(not address_allowed(ip) for ip in ips):
        raise AddressRejected("hostname resolves to a non-public address; refusing to connect")
    return ips


# ------------------------------------------------------------------ bounded, pinned fetching
class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to a pre-validated IP. Certificate and SNI checks use the hostname; no second DNS lookup happens."""

    def __init__(self, host: str, ip: str, port: int = 443, timeout: float = 10.0):
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        super().__init__(host, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = ip
        self._raw_sock: Any = None

    def close(self) -> None:
        try:
            super().close()
        finally:
            raw, self._raw_sock = self._raw_sock, None
            if raw is not None:
                try:
                    raw.close()
                except OSError:
                    pass

    def connect(self) -> None:
        sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            # wrap_socket takes over the descriptor, so keep a duplicate the watchdog can shut down mid-handshake
            self._raw_sock = sock.dup()
        except OSError:
            self._raw_sock = None
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


Opener = Callable[[str, str, int, float], http.client.HTTPConnection]


def default_opener(host: str, ip: str, port: int, timeout: float) -> http.client.HTTPConnection:
    return _PinnedHTTPSConnection(host, ip, port, timeout)


@dataclass
class Response:
    status: int
    headers: List[Tuple[str, str]]
    body: bytes
    truncated: bool
    tls: Optional[Dict[str, Any]]


def _safe_split(url: str):
    """urlsplit that returns None instead of raising on malformed input (e.g. 'https://[')."""
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _abort_connection(conn: Any, fired: "threading.Event", socks: List[Any]) -> None:
    """Watchdog: force a blocked read or handshake to end when the overall deadline passes.

    http.client drops conn.sock once a "Connection: close" response starts, so the sockets are tracked separately.
    """
    fired.set()
    for sock in list(socks) + [getattr(conn, "sock", None), getattr(conn, "_raw_sock", None)]:
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except (OSError, ValueError):
                pass


def _raise_if_expired(fired: "threading.Event", deadline: float) -> None:
    if fired.is_set() or time.monotonic() > deadline:
        raise FetchFailed("timeout", "overall time budget exhausted")


def _tls_info(sock: Any) -> Optional[Dict[str, Any]]:
    if isinstance(sock, ssl.SSLSocket):
        return {"version": sock.version(), "cipher": sock.cipher(), "cert": sock.getpeercert()}
    return None


def fetch(host: str, ips: Sequence[str], path: str, opener: Opener, *, timeout: float,
          max_bytes: int, deadline: float) -> Response:
    last: Optional[FetchFailed] = None
    for ip in ips:
        if time.monotonic() > deadline:
            raise FetchFailed("timeout", "overall time budget exhausted")
        conn = None
        fired = threading.Event()
        socks: List[Any] = []
        timer: Optional[threading.Timer] = None
        try:
            conn = opener(host, ip, 443, max(0.05, min(timeout, deadline - time.monotonic())))
            # A server that trickles bytes can keep a blocking read alive past every per-read timeout,
            # so a watchdog shuts the socket down when the overall deadline passes.
            timer = threading.Timer(max(0.0, deadline - time.monotonic()), _abort_connection, args=(conn, fired, socks))
            timer.daemon = True
            timer.start()
            conn.connect()  # connect first so TLS details can be read before the connection is closed
            socks.append(conn.sock)
            tls = _tls_info(conn.sock)
            conn.request("GET", path, headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,*/*;q=0.5",
                "Accept-Encoding": "identity",  # never ask for compression (decompression bombs)
                "Connection": "close",
            })
            resp = conn.getresponse()
            body = bytearray()
            truncated = False
            while True:
                if time.monotonic() > deadline:
                    raise FetchFailed("timeout", "overall time budget exhausted while reading")
                chunk = resp.read(min(8192, max_bytes + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > max_bytes:
                    del body[max_bytes:]
                    truncated = True
                    break
            if fired.is_set():
                raise FetchFailed("timeout", "overall time budget exhausted")
            return Response(resp.status, list(resp.getheaders()), bytes(body), truncated, tls)
        except FetchFailed:
            raise
        except ssl.SSLCertVerificationError as exc:
            _raise_if_expired(fired, deadline)
            raise FetchFailed("cert", "certificate verification failed: %s" % (exc.verify_message or "unknown reason"))
        except ssl.SSLError as exc:
            _raise_if_expired(fired, deadline)
            raise FetchFailed("tls", "TLS handshake failed (%s)" % type(exc).__name__)
        except (socket.timeout, TimeoutError):
            last = FetchFailed("timeout", "timed out")
        except http.client.HTTPException as exc:
            _raise_if_expired(fired, deadline)
            raise FetchFailed("http", "malformed HTTP response (%s)" % type(exc).__name__)
        except OSError as exc:
            _raise_if_expired(fired, deadline)
            last = FetchFailed("connect", "could not connect (%s)" % type(exc).__name__)
        finally:
            if timer is not None:
                timer.cancel()
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
    raise last or FetchFailed("connect", "no address could be reached")


# ------------------------------------------------------------------ ownership proof
_PROOF_RE = re.compile(r"^whatsexposed-verify:(\d{10}):([0-9a-f]{16,64})$")


def make_token(now: Optional[float] = None) -> str:
    ts = int(time.time() if now is None else now)
    return "whatsexposed-verify:%d:%s" % (ts, secrets.token_hex(8))


def verify_proof(resp: Response, now: float) -> None:
    """Proves control of the site's web root for 24h. It is NOT proof of legal authorisation."""
    if resp.status != 200:
        raise ProofFailed("proof file not served at %s (HTTP %d; redirects are not followed)" % (PROOF_PATH, resp.status))
    if resp.truncated:
        raise ProofFailed("proof file is too large")
    m = _PROOF_RE.match(resp.body.decode("ascii", "ignore").strip())
    if not m:
        raise ProofFailed("proof file does not contain a valid whatsexposed token")
    age = now - int(m.group(1))
    if age < -300:
        raise ProofFailed("proof token is dated in the future")
    if age > PROOF_MAX_AGE:
        raise ProofFailed("proof token is older than 24 hours; generate a new one")


# ------------------------------------------------------------------ analysis (observations, not verdicts)
def _headers_map(headers: Sequence[Tuple[str, str]]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for k, v in headers:
        out.setdefault(k.lower(), []).append(v)
    return out


def _f(rule: str, sev: str, title: str, origin: str, confidence: str, detail: str = "", evidence: str = "") -> Finding:
    return Finding(rule, sev, title, origin, detail="confidence: %s. %s" % (confidence, detail), evidence=evidence,
                   tool="webcheck")


def _csp_findings(h: Dict[str, List[str]], origin: str) -> List[Finding]:
    csp = h.get("content-security-policy")
    if not csp:
        if h.get("content-security-policy-report-only"):
            return [_f("web.csp_report_only", "low", "Content-Security-Policy is report-only (not enforced)", origin, "high")]
        return [_f("web.csp_missing", "medium", "Content-Security-Policy header is missing", origin, "high",
                   "A CSP limits what injected script can do.")]
    directives: Dict[str, List[str]] = {}
    for part in csp[0].split(";"):
        toks = part.strip().split()
        if toks:
            directives[toks[0].lower()] = toks[1:]
    scripts = directives.get("script-src") or directives.get("default-src")
    out: List[Finding] = []
    if scripts is None:
        out.append(_f("web.csp_weak", "low", "CSP does not restrict script sources", origin, "medium"))
        return out
    strict = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or t == "'strict-dynamic'" for t in scripts)
    problems = []
    if "'unsafe-inline'" in scripts and not strict:
        problems.append("'unsafe-inline'")
    if "'unsafe-eval'" in scripts:
        problems.append("'unsafe-eval'")
    problems += [t for t in scripts if t in ("*", "data:", "http:")]
    if problems:
        out.append(_f("web.csp_weak", "low", "CSP allows risky script sources: " + ", ".join(problems), origin, "medium",
                      "Weak script-src values reduce the protection a CSP gives."))
    return out


def _hsts_findings(h: Dict[str, List[str]], origin: str) -> List[Finding]:
    hsts = h.get("strict-transport-security")
    if not hsts:
        return [_f("web.hsts_missing", "medium", "Strict-Transport-Security header is missing", origin, "high",
                   "Browsers may be downgraded to HTTP on first visit.")]
    m = re.search(r"max-age\s*=\s*(\d+)", hsts[0], re.I)
    if not m or int(m.group(1)) < 15552000:
        return [_f("web.hsts_weak", "low", "HSTS max-age is missing or shorter than 180 days", origin, "high",
                   evidence=hsts[0])]
    return []


_SESSIONISH = re.compile(r"(sess|sid|auth|token|jwt|login|csrf)", re.I)


def _cookie_findings(h: Dict[str, List[str]], origin: str) -> List[Finding]:
    groups: Dict[str, Tuple[str, str, List[str]]] = {}

    def add(rule: str, sev: str, title: str, name: str) -> None:
        groups.setdefault(rule, (sev, title, []))[2].append(name)

    for line in h.get("set-cookie", []):
        parts = [p.strip() for p in line.split(";")]
        name = parts[0].split("=", 1)[0].strip()[:40]  # the VALUE is never read into a finding
        attrs = {a.split("=", 1)[0].strip().lower(): (a.split("=", 1)[1].strip().lower() if "=" in a else "")
                 for a in parts[1:]}
        if "secure" not in attrs:
            add("web.cookie_no_secure", "medium", "Cookies set without the Secure flag", name)
        if "httponly" not in attrs:
            sev = "medium" if _SESSIONISH.search(name) else "low"
            add("web.cookie_no_httponly", sev, "Cookies set without the HttpOnly flag", name)
        if "samesite" not in attrs:
            add("web.cookie_no_samesite", "low", "Cookies set without a SameSite attribute", name)
        elif attrs.get("samesite") == "none" and "secure" not in attrs:
            add("web.cookie_samesite_none_insecure", "medium", "Cookies use SameSite=None without Secure", name)
    out = []
    for rule, (sev, title, names) in groups.items():
        shown = ", ".join(sorted(set(names))[:5]) + (" ..." if len(set(names)) > 5 else "")
        out.append(_f(rule, sev, title + " (%s)" % shown, origin, "high", "Cookie values are never recorded."))
    return out


def _header_findings(h: Dict[str, List[str]], origin: str) -> List[Finding]:
    out = _hsts_findings(h, origin) + _csp_findings(h, origin)
    if "nosniff" not in " ".join(h.get("x-content-type-options", [])).lower():
        out.append(_f("web.nosniff_missing", "low", "X-Content-Type-Options: nosniff is missing", origin, "high"))
    csp = " ".join(h.get("content-security-policy", [])).lower()
    xfo = " ".join(h.get("x-frame-options", [])).lower()
    if "frame-ancestors" not in csp and not ("deny" in xfo or "sameorigin" in xfo):
        out.append(_f("web.framing_unprotected", "low", "No clickjacking protection (X-Frame-Options or CSP frame-ancestors)",
                      origin, "high"))
    if "referrer-policy" not in h:
        out.append(_f("web.referrer_policy_missing", "info", "Referrer-Policy header is missing", origin, "high"))
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        for value in h.get(name, []):
            if re.search(r"\d+\.\d+", value):
                out.append(_f("web.banner_version", "low", "%s header discloses a version" % name.title(), origin, "low",
                              "Banners can be spoofed or reflect backported fixes; treat as a hint only.",
                              evidence="%s: %s" % (name, value)))
    acao = " ".join(h.get("access-control-allow-origin", [])).strip()
    acac = " ".join(h.get("access-control-allow-credentials", [])).strip().lower()
    if acao == "null":
        out.append(_f("web.cors_null", "medium", "CORS allows the 'null' origin", origin, "low",
                      "Observed from one response without a browser context; verify before acting."))
    elif acao == "*" and acac == "true":
        out.append(_f("web.cors_wildcard_credentials", "medium", "CORS combines '*' with credentials", origin, "low",
                      "Browsers reject this pair, but it signals a misconfigured policy."))
    out += _cookie_findings(h, origin)
    return out


class _ResourceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.items: List[Tuple[str, str, bool]] = []  # (tag, url, has_integrity)

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "script" and a.get("src"):
            self.items.append((tag, a["src"].strip(), bool(a.get("integrity"))))
        elif tag == "link" and "stylesheet" in a.get("rel", "").lower().split() and a.get("href"):
            self.items.append((tag, a["href"].strip(), bool(a.get("integrity"))))


def _resource_findings(html: str, host: str, origin: str) -> List[Finding]:
    parser = _ResourceParser()
    try:
        parser.feed(html)
    except Exception:  # malformed HTML must never crash the report
        return []
    no_sri: List[str] = []
    insecure: List[str] = []
    for _tag, url, has_sri in parser.items:
        full = "https:" + url if url.startswith("//") else url
        if not re.match(r"https?://", full, re.I):
            continue
        parts = _safe_split(full)
        if parts is None:
            continue
        if parts.scheme == "http":
            insecure.append(parts.hostname or "?")
        if parts.hostname and parts.hostname.lower() != host and not has_sri:
            no_sri.append(parts.hostname.lower())
    out: List[Finding] = []
    if insecure:
        out.append(_f("web.mixed_content", "medium", "Page loads scripts/styles over plain HTTP (%s)" % ", ".join(sorted(set(insecure))[:5]),
                      origin, "high"))
    if no_sri:
        out.append(_f("web.sri_missing", "low",
                      "Third-party scripts/styles without Subresource Integrity (%s)" % ", ".join(sorted(set(no_sri))[:5]),
                      origin, "medium",
                      "Static check of this one page only; the resources were not fetched, and a CDN hostname may be "
                      "first-party in practice."))
    return out


def analyze_tls(tls: Optional[Dict[str, Any]], origin: str, now: float) -> List[Finding]:
    if not tls or not tls.get("cert"):
        return []
    try:
        days = (ssl.cert_time_to_seconds(tls["cert"]["notAfter"]) - now) / 86400.0
    except (KeyError, ValueError):
        return []
    if days < 0:
        return [_f("web.cert_expired", "high", "TLS certificate has expired", origin, "high")]
    if days < 14:
        return [_f("web.cert_expiring", "medium", "TLS certificate expires in %d days" % days, origin, "high")]
    if days < 30:
        return [_f("web.cert_expiring", "low", "TLS certificate expires in %d days" % days, origin, "high")]
    return []


def analyze(resp: Response, host: str, origin: str, now: float) -> List[Finding]:
    h = _headers_map(resp.headers)
    findings = _header_findings(h, origin) + analyze_tls(resp.tls, origin, now)
    if 300 <= resp.status < 400:
        loc_parts = _safe_split(" ".join(h.get("location", [""])))
        loc = (loc_parts.hostname if loc_parts else None) or "(relative)"
        findings.append(_f("web.redirect_not_followed", "info", "Page redirects to %s (not followed)" % loc, origin, "high",
                           "Only this response was assessed."))
    ctype = " ".join(h.get("content-type", [])).lower()
    if "text/html" in ctype and resp.body:
        findings += _resource_findings(resp.body.decode("utf-8", "replace"), host, origin)
    findings.sort(key=lambda f: (-sev_rank(f.severity), f.rule))
    return findings


# ------------------------------------------------------------------ orchestration
@dataclass
class WebResult:
    target: str
    ips: List[str] = field(default_factory=list)
    requests: List[Tuple[str, str, Any]] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    not_assessed: List[str] = field(default_factory=lambda: list(NOT_ASSESSED))


def run_scan(url: str, *, opener: Optional[Opener] = None, resolver: Optional[Callable[..., Any]] = None,
             now: Optional[float] = None, timeout: float = 10.0, total_budget: float = 30.0) -> WebResult:
    opener = opener or default_opener
    resolver = resolver or socket.getaddrinfo
    now = time.time() if now is None else now
    deadline = time.monotonic() + total_budget
    host, path = parse_target(url)
    origin = "https://%s%s" % (host, path)
    ips = resolve_public(host, resolver)  # exactly one resolution per run
    result = WebResult(target=origin, ips=ips)

    try:
        proof = fetch(host, ips, PROOF_PATH, opener, timeout=timeout, max_bytes=PROOF_MAX_BYTES + 1, deadline=deadline)
    except FetchFailed as exc:
        raise ProofFailed("could not fetch the proof file: %s" % exc)
    result.requests.append(("GET", PROOF_PATH, proof.status))
    verify_proof(proof, now)

    try:
        page = fetch(host, ips, path, opener, timeout=timeout, max_bytes=MAX_BODY, deadline=deadline)
    except FetchFailed as exc:
        sev = "high" if exc.kind in ("cert", "tls") else "medium"
        result.findings.append(_f("web.fetch_failed", sev, "Page could not be fetched: %s" % exc, origin, "high"))
        return result
    result.requests.append(("GET", path, page.status))
    result.findings = analyze(page, host, origin, now)
    return result


# ------------------------------------------------------------------ output
def _summary(findings: Sequence[Finding]) -> Dict[str, int]:
    return {s: sum(1 for f in findings if f.severity == s) for s in reversed(SEVERITIES)}


def to_text(res: WebResult) -> str:
    lines = ["whatsexposed webcheck %s: observations about one page, NOT a vulnerability scan" % __version__,
             "Target: %s (resolved once to %s)" % (res.target, ", ".join(res.ips)),
             "Requests made (%d): %s" % (len(res.requests), "; ".join("%s %s -> %s" % r for r in res.requests)),
             "Summary: " + ", ".join("%s %d" % kv for kv in _summary(res.findings).items()), ""]
    if not res.findings:
        lines.append("No observations at or above 'info'.")
    current = None
    for f in res.findings:
        if f.severity != current:
            current = f.severity
            lines.append("== %s ==" % current.upper())
        lines.append("[%s] %s" % (f.rule, f.title))
        lines.append("    %s" % f.detail)
        if f.evidence:
            lines.append("    evidence: %s" % f.evidence)
    lines += ["", "NOT ASSESSED (absence of findings here does not mean the site is secure):"]
    lines += ["  - " + n for n in res.not_assessed]
    return "\n".join(lines) + "\n"


def to_json(res: WebResult) -> str:
    return json.dumps({
        "tool": "whatsexposed webcheck", "version": __version__, "target": res.target, "addresses": res.ips,
        "requests": [list(r) for r in res.requests], "summary": _summary(res.findings),
        "findings": [f.to_dict() for f in res.findings], "not_assessed": res.not_assessed,
    }, indent=2)


TOKEN_HELP = """Ownership proof for webcheck (valid 24 hours)

1. Make this exact line the ONLY content of a file served at:
   https://YOUR-HOST%s

   %s

2. Run:  whatsexposed webcheck scan https://YOUR-HOST/ --confirm-authorized

This proves you control the site's web root. It is NOT legal permission: scan only sites you own or have written
authorisation to test. Remove the file afterwards.
"""
