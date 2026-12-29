from __future__ import annotations

import argparse
import json
import sys

from .core import ORDER, audit, normalize_url, render_markdown, render_text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="wp-doctor",
        description="Passive WordPress health and security audit. Only run it on sites you own or are authorised to test.",
    )
    ap.add_argument("url")
    ap.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    ap.add_argument("--delay", type=float, default=0.5, help="seconds to wait between requests (default 0.5)")
    ap.add_argument("--fail-on", choices=ORDER[:4], default="high", help="exit with 1 if a failed check has at least this severity")
    args = ap.parse_args(argv)
    try:
        url = normalize_url(args.url)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 2
    rep = audit(url, delay=args.delay)
    if args.format == "json":
        print(json.dumps(rep.to_dict(), indent=2))
    elif args.format == "markdown":
        print(render_markdown(rep), end="")
    else:
        print(render_text(rep), end="")
    return 1 if rep.failed(args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
