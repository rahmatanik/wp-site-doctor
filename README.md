# wp-site-doctor

[![CI](https://github.com/rahmatanik/wp-site-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/rahmatanik/wp-site-doctor/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Stdlib only](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen) ![License](https://img.shields.io/badge/license-MIT-blue)

Find the common WordPress problems on **your own** site in a few seconds: exposed `debug.log`,
leaked `.env` or `.git` folders, username enumeration, open XML-RPC, missing security headers,
no HTTPS redirect. No plugin to install and nothing written to your site.

```bash
pip install .
wp-doctor https://your-site.com
```

```
WordPress audit for https://your-site.com
Score: 62/100

FAIL [critical] debug.log is not publicly readable
                /wp-content/debug.log is downloadable and may contain paths, queries and secrets.
                Fix: Delete it, set WP_DEBUG_LOG to a path outside the web root, and deny access to *.log files.
FAIL [medium]   XML-RPC is disabled
...
```

## Checks

| Check | Severity |
|---|---|
| Site reachable, HTTPS served, HTTP redirects to HTTPS | critical / high |
| `debug.log`, `.env`, `.git/HEAD`, `wp-config.php` backups not downloadable | critical |
| XML-RPC disabled, REST API does not list usernames, directory listing off | medium |
| Security headers: nosniff, clickjacking protection, Referrer-Policy, HSTS | low / medium |
| WordPress version not exposed (`generator` tag, `readme.html`), author enumeration | low |
| XML sitemap and `robots.txt` present | info |

Each failed check says what was found and how to fix it. The score starts at 100 and drops by
severity. Catch-all pages that return the homepage for every URL (soft 404s) are recognised and do
not cause false alarms.

## Options

```bash
wp-doctor https://your-site.com --format markdown > audit.md   # or --format json
wp-doctor https://your-site.com --fail-on medium               # exit code 1 for CI
wp-doctor https://your-site.com --delay 1                      # seconds between requests
```

## Safe by design

- Only plain `GET` requests for public URLs; it reads at most 64 KB per response
- No login attempts, no payloads, no brute force, no plugin or theme fingerprinting
- Sends an honest `User-Agent` and waits between requests (0.5 s by default)
- **Only use it on sites you own or are authorised to test**

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .
python -m unittest discover -s tests -v
```

## License

MIT © Rahmat Ullah
