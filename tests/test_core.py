import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import json

from wp_doctor.core import Response, audit, normalize_url, render_markdown, render_text
from wp_doctor.cli import main

GOOD_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "referrer-policy": "strict-origin-when-cross-origin",
    "strict-transport-security": "max-age=31536000",
}
HTML = "<!doctype html><html><head><title>x</title></head><body>hi</body></html>"
SITEMAP = '<?xml version="1.0"?><urlset></urlset>'


def fake(routes):
    """Build a fetcher from a dict of URL -> Response; anything else is a 404 page."""
    def fetch(url):
        return routes.get(url, Response(404, {}, HTML))
    return fetch


def secure_site(base="https://example.com"):
    return {
        base + "/": Response(200, GOOD_HEADERS, HTML),
        "http://" + base[len("https://"):] + "/": Response(301, {"location": base + "/"}, ""),
        base + "/wp-sitemap.xml": Response(200, {}, SITEMAP),
        base + "/robots.txt": Response(200, {}, "User-agent: *\nDisallow:"),
    }


def failed_ids(report):
    return sorted(f.id for f in report.findings if not f.passed)


class AuditTests(unittest.TestCase):
    def test_hardened_site_scores_100(self):
        rep = audit("https://example.com", fake(secure_site()))
        self.assertEqual(failed_ids(rep), [])
        self.assertEqual(rep.score, 100)

    def test_unreachable_site(self):
        rep = audit("https://example.com", lambda url: None)
        self.assertEqual(failed_ids(rep), ["reachable"])
        self.assertEqual(rep.score, 70)

    def test_vulnerable_site_reports_each_problem(self):
        base = "https://example.com"
        routes = {
            base + "/": Response(200, {}, HTML.replace("<head>", '<head><meta name="generator" content="WordPress 5.8.1">')),
            "http://example.com/": Response(200, {}, HTML),
            base + "/readme.html": Response(200, {}, "<html><head></head>WordPress readme</html>"),
            base + "/xmlrpc.php": Response(405, {}, "XML-RPC server accepts POST requests only."),
            base + "/wp-json/wp/v2/users": Response(200, {}, json.dumps([{"id": 1, "slug": "admin"}])),
            base + "/?author=1": Response(301, {"location": base + "/author/admin/"}, ""),
            base + "/wp-content/debug.log": Response(200, {}, "[28-Dec-2026] PHP Warning: x"),
            base + "/.env": Response(200, {}, "DB_PASSWORD=hunter2\nAPI_KEY=abc"),
            base + "/.git/HEAD": Response(200, {}, "ref: refs/heads/main"),
            base + "/wp-content/uploads/": Response(200, {}, "<title>Index of /wp-content/uploads</title>"),
        }
        rep = audit(base, fake(routes))
        self.assertEqual(failed_ids(rep), sorted([
            "https-redirect", "hdr-nosniff", "hdr-frame", "hdr-referrer", "hdr-hsts", "version-meta", "readme-html", "xmlrpc",
            "rest-users", "author-enum", "debug-log", "secret-files", "dir-listing", "sitemap", "robots",
        ]))
        self.assertEqual(rep.score, 0)
        secret = next(f for f in rep.findings if f.id == "secret-files")
        self.assertIn("/.env", secret.detail)
        self.assertIn("/.git/HEAD", secret.detail)
        self.assertIn("5.8.1", next(f for f in rep.findings if f.id == "version-meta").detail)

    def test_soft_404_pages_do_not_cause_false_positives(self):
        routes = secure_site()
        # A catch-all that returns the homepage HTML with status 200 for every path.
        def fetch(url):
            return routes.get(url) or Response(200, {}, HTML)
        rep = audit("https://example.com", fetch)
        for bad in ("debug-log", "secret-files", "dir-listing", "rest-users", "xmlrpc", "readme-html"):
            self.assertNotIn(bad, failed_ids(rep))

    def test_plain_http_site(self):
        rep = audit("http://example.com", fake({"http://example.com/": Response(200, {}, HTML)}))
        self.assertIn("https", failed_ids(rep))
        self.assertNotIn("hdr-hsts", [f.id for f in rep.findings])

    def test_failed_filter_and_renderers(self):
        rep = audit("https://example.com", fake({"https://example.com/": Response(200, {}, HTML)}))
        self.assertTrue(all(f.severity in ("critical", "high") for f in rep.failed("high")))
        self.assertIn("Score:", render_text(rep))
        self.assertIn("# WordPress audit", render_markdown(rep))

    def test_normalize_url(self):
        self.assertEqual(normalize_url("example.com/"), "https://example.com")
        self.assertEqual(normalize_url("http://example.com/blog/"), "http://example.com/blog")
        with self.assertRaises(ValueError):
            normalize_url("ftp://example.com")

    def test_cli_rejects_bad_urls(self):
        self.assertEqual(main(["ftp://example.com"]), 2)


if __name__ == "__main__":
    unittest.main()
