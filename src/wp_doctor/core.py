"""Passive WordPress site audit.

Every check is a plain GET request for a public URL that any visitor (or search engine) can request.
Nothing is modified, no credentials are tried, and no payloads are sent. Only run it against sites you own
or are authorised to test.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Callable

USER_AGENT = "wp-site-doctor/1.0 (+https://github.com/rahmatanik/wp-site-doctor)"
MAX_READ = 64 * 1024
WEIGHTS = {"critical": 30, "high": 15, "medium": 8, "low": 3, "info": 0}
ORDER = ["critical", "high", "medium", "low", "info"]


@dataclass
class Response:
    status: int
    headers: dict[str, str] = field(default_factory=dict)  # lower-case names
    body: str = ""

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    passed: bool
    detail: str = ""
    fix: str = ""


@dataclass
class Report:
    url: str
    score: int
    findings: list[Finding]

    def failed(self, at_least: str = "low") -> list[Finding]:
        limit = ORDER.index(at_least)
        return [f for f in self.findings if not f.passed and ORDER.index(f.severity) <= limit]

    def to_dict(self) -> dict:
        return {"url": self.url, "score": self.score, "findings": [asdict(f) for f in self.findings]}


Fetch = Callable[[str], "Response | None"]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # report redirects instead of following them
        return None


def http_fetch(url: str) -> Response | None:
    """GET a URL without following redirects. Returns None on network errors."""
    if urllib.parse.urlparse(url).scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs are supported")
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with opener.open(req, timeout=15) as r:
            return Response(r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(MAX_READ).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            body = e.read(MAX_READ).decode("utf-8", "replace")
        except Exception:
            body = ""
        return Response(e.code, {k.lower(): v for k, v in e.headers.items()}, body)
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I):
        raw = "https://" + raw
    p = urllib.parse.urlparse(raw)
    if p.scheme not in ("http", "https") or not p.netloc:
        raise ValueError(f"Not a valid http(s) URL: {raw}")
    return f"{p.scheme}://{p.netloc}{p.path.rstrip('/')}"


def _looks_html(body: str) -> bool:
    head = body.lstrip()[:200].lower()
    return head.startswith("<!doctype") or head.startswith("<html") or "<head" in head


def audit(base: str, fetch: Fetch = http_fetch, delay: float = 0.0) -> Report:
    base = normalize_url(base)
    cache: dict[str, Response | None] = {}

    def get(path: str) -> Response | None:
        url = path if path.startswith("http") else base + path
        if url not in cache:
            if cache and delay:
                time.sleep(delay)
            cache[url] = fetch(url)
        return cache[url]

    findings: list[Finding] = []
    add = lambda *a, **k: findings.append(Finding(*a, **k))  # noqa: E731

    home = get("/")
    if home is None:
        add("reachable", "Site is reachable", "critical", False, "No response from the server.", "Check the URL and your network connection.")
        return Report(base, _score(findings), findings)
    add("reachable", "Site is reachable", "critical", True)

    # ------------------------------------------------------------------ HTTPS
    https = base.startswith("https://")
    if not https:
        add("https", "Site is served over HTTPS", "high", False, "The URL uses plain http.", "Install a TLS certificate and redirect all traffic to https.")
    else:
        plain = fetch("http://" + base[len("https://"):] + "/")
        ok = plain is not None and plain.status in (301, 302, 307, 308) and plain.header("location").startswith("https://")
        add("https-redirect", "HTTP redirects to HTTPS", "high", ok, "" if ok else "The plain http:// version does not redirect to https://.",
            "Force HTTPS in your server config or with a redirect rule.")

    # --------------------------------------------------------------- headers
    h = home.header
    add("hdr-nosniff", "X-Content-Type-Options: nosniff", "low", h("x-content-type-options").lower() == "nosniff", "", "Send `X-Content-Type-Options: nosniff`.")
    framed = bool(h("x-frame-options")) or "frame-ancestors" in h("content-security-policy").lower()
    add("hdr-frame", "Clickjacking protection (X-Frame-Options or frame-ancestors)", "medium", framed, "", "Send `X-Frame-Options: SAMEORIGIN`.")
    add("hdr-referrer", "Referrer-Policy header", "low", bool(h("referrer-policy")), "", "Send `Referrer-Policy: strict-origin-when-cross-origin`.")
    if https:
        add("hdr-hsts", "Strict-Transport-Security (HSTS)", "medium", bool(h("strict-transport-security")), "", "Send `Strict-Transport-Security: max-age=31536000` once HTTPS works everywhere.")

    # ------------------------------------------------------- version exposure
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress ([\d.]+)', home.body, re.I)
    add("version-meta", "WordPress version not exposed in the page source", "low", m is None,
        f"The generator tag reveals WordPress {m.group(1)}." if m else "", "Remove it: `remove_action('wp_head', 'wp_generator');`")
    readme = get("/readme.html")
    readme_open = bool(readme and readme.status == 200 and "wordpress" in readme.body.lower())
    add("readme-html", "readme.html is not publicly reachable", "low", not readme_open, "/readme.html reveals the WordPress version." if readme_open else "",
        "Delete readme.html from the site root (WordPress recreates it on updates, so automate it).")

    # --------------------------------------------------------------- XML-RPC
    x = get("/xmlrpc.php")
    xml_on = bool(x and (x.status == 405 or "xml-rpc server accepts post requests only" in x.body.lower()))
    add("xmlrpc", "XML-RPC is disabled", "medium", not xml_on, "xmlrpc.php answers requests; it is a common target for brute force and pingback abuse." if xml_on else "",
        "Block /xmlrpc.php at the server or use `add_filter('xmlrpc_enabled', '__return_false');` if you do not use it.")

    # --------------------------------------------------- user enumeration
    users = get("/wp-json/wp/v2/users")
    slugs: list[str] = []
    if users and users.status == 200:
        try:
            data = json.loads(users.body)
            if isinstance(data, list):
                slugs = [str(u.get("slug", "")) for u in data if isinstance(u, dict) and u.get("slug")]
        except ValueError:
            pass
    add("rest-users", "REST API does not list usernames", "medium", not slugs,
        f"/wp-json/wp/v2/users exposes: {', '.join(slugs[:5])}" if slugs else "",
        "Restrict the users endpoint to logged-in users with a `rest_endpoints` filter or a security plugin.")
    author = get("/?author=1")
    leaked = bool(author and author.status in (301, 302) and re.search(r"/author/[^/]+", author.header("location")))
    add("author-enum", "Author archives do not reveal usernames", "low", not leaked,
        f"/?author=1 redirects to {author.header('location')}" if leaked and author else "", "Redirect author archives or block the `?author=` query.")

    # ------------------------------------------------------ exposed files
    dbg = get("/wp-content/debug.log")
    dbg_open = bool(dbg and dbg.status == 200 and dbg.body.strip() and not _looks_html(dbg.body))
    add("debug-log", "debug.log is not publicly readable", "critical", not dbg_open, "/wp-content/debug.log is downloadable and may contain paths, queries and secrets." if dbg_open else "",
        "Delete it, set `WP_DEBUG_LOG` to a path outside the web root, and deny access to *.log files.")

    secrets = [
        ("/.env", lambda r: bool(re.search(r"^[A-Z_][A-Z0-9_]*=", r.body, re.M)) and not _looks_html(r.body)),
        ("/.git/HEAD", lambda r: r.body.strip().startswith("ref:")),
        ("/wp-config.php.bak", lambda r: "DB_PASSWORD" in r.body),
        ("/wp-config.php~", lambda r: "DB_PASSWORD" in r.body),
        ("/wp-config.old", lambda r: "DB_PASSWORD" in r.body),
        ("/wp-config.php.save", lambda r: "DB_PASSWORD" in r.body),
    ]
    exposed = []
    for path, test in secrets:
        r = get(path)
        if r and r.status == 200 and r.body and test(r):
            exposed.append(path)
    add("secret-files", "No secret or backup files are reachable", "critical", not exposed,
        "Reachable: " + ", ".join(exposed) if exposed else "", "Remove these files from the web root and rotate every credential they contained.")

    up = get("/wp-content/uploads/")
    listing = bool(up and up.status == 200 and "index of" in up.body.lower())
    add("dir-listing", "Directory listing is disabled", "medium", not listing, "/wp-content/uploads/ lists its files." if listing else "", "Add `Options -Indexes` (Apache) or `autoindex off;` (nginx).")

    # ---------------------------------------------------------------- SEO
    sitemap = None
    for p in ("/wp-sitemap.xml", "/sitemap.xml", "/sitemap_index.xml"):
        r = get(p)
        if r and r.status == 200 and ("<urlset" in r.body or "<sitemapindex" in r.body):
            sitemap = p
            break
    add("sitemap", "XML sitemap is available", "info", sitemap is not None, f"Found {sitemap}." if sitemap else "", "Enable WordPress core sitemaps or an SEO plugin sitemap.")
    robots = get("/robots.txt")
    add("robots", "robots.txt exists", "info", bool(robots and robots.status == 200 and not _looks_html(robots.body)), "", "Add a robots.txt that references your sitemap.")

    return Report(base, _score(findings), findings)


def _score(findings: list[Finding]) -> int:
    return max(0, 100 - sum(WEIGHTS[f.severity] for f in findings if not f.passed))


def render_text(rep: Report) -> str:
    out = [f"WordPress audit for {rep.url}", f"Score: {rep.score}/100", ""]
    for f in sorted(rep.findings, key=lambda f: (f.passed, ORDER.index(f.severity))):
        mark = "PASS" if f.passed else f"FAIL [{f.severity}]"
        out.append(f"{mark:<14} {f.title}")
        if not f.passed:
            if f.detail:
                out.append(f"{'':<14} {f.detail}")
            if f.fix:
                out.append(f"{'':<14} Fix: {f.fix}")
    return "\n".join(out) + "\n"


def render_markdown(rep: Report) -> str:
    out = [f"# WordPress audit: {rep.url}", "", f"**Score: {rep.score}/100**", ""]
    bad = [f for f in rep.findings if not f.passed]
    out.append(f"## Issues ({len(bad)})" if bad else "## No issues found")
    for f in sorted(bad, key=lambda f: ORDER.index(f.severity)):
        out += ["", f"### {f.title} ({f.severity})", f.detail, "", f"**Fix:** {f.fix}" if f.fix else ""]
    ok = [f for f in rep.findings if f.passed]
    if ok:
        out += ["", "## Passed", ""] + [f"- {f.title}" for f in ok]
    return "\n".join(x for x in out if x is not None) + "\n"
