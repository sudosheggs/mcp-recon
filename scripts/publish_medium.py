#!/usr/bin/env python3
"""Publish the writeup to Medium through the official API.

The script never stores, prints, or asks for your account password. It reads a
Medium **integration token** from the environment, so the secret stays in your
shell and out of this repo.

Setup
-----
1. Medium -> Settings -> Security and apps -> Integration tokens -> create one.
2. Export it in your shell (not in a file that gets committed):

       export MEDIUM_TOKEN='...'

Usage
-----
    # preview without calling the API
    python scripts/publish_medium.py --dry-run

    # save as a draft (recommended first)
    python scripts/publish_medium.py --draft

    # publish publicly
    python scripts/publish_medium.py --public

    # different file / tags
    python scripts/publish_medium.py --file docs/medium-writeup.md \
        --tags "MCP,AI Security,Cybersecurity,AppSec"
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

API = "https://api.medium.com/v1"
DEFAULT_TAGS = "MCP,AI Security,Cybersecurity,AppSec,Penetration Testing"


def _request(url: str, token: str, method: str = "GET", payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Authorization", f"Bearer {token}")
    request.add_header("Accept", "application/json")
    if data is not None:
        request.add_header("Content-Type", "application/json")

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        # The token is only ever in the request header, never in the response.
        raise SystemExit(f"Medium API error {exc.code}: {body[:500]}")
    except Exception as exc:  # network / DNS / TLS
        raise SystemExit(f"request failed: {exc}")


def split_title(markdown: str) -> tuple[str, str]:
    """Pull the first `# Title` out so Medium doesn't render it twice."""
    lines = markdown.splitlines()
    for index, line in enumerate(lines):
        if line.startswith("# "):
            title = line[2:].strip()
            body = "\n".join(lines[:index] + lines[index + 1 :]).strip()
            return title, body
    return "Untitled", markdown.strip()


def strip_local_images(markdown: str) -> tuple[str, int]:
    """Remove repo-relative images; the API cannot fetch them. Upload those in
    the Medium editor after the draft is created."""
    pattern = r"!\[[^\]]*\]\((?!https?://)[^)]+\)\n?"
    cleaned, count = re.subn(pattern, "", markdown)
    return cleaned.strip(), count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Publish a Markdown file to Medium.")
    parser.add_argument("--file", default="docs/medium-writeup.md")
    parser.add_argument(
        "--draft", action="store_true", help="save as a draft (default behaviour)"
    )
    parser.add_argument("--public", action="store_true", help="publish publicly")
    parser.add_argument("--tags", default=DEFAULT_TAGS)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print what would be sent, without calling the API",
    )
    args = parser.parse_args(argv)

    path = Path(args.file)
    if not path.exists():
        raise SystemExit(f"file not found: {path}")

    title, body = split_title(path.read_text(encoding="utf-8"))
    body, dropped = strip_local_images(body)
    if dropped:
        print(
            f"note: removed {dropped} local image reference(s); "
            "add header-1.png and e2e-output.png in the Medium editor.",
            file=sys.stderr,
        )
    tags = [tag.strip() for tag in args.tags.split(",") if tag.strip()][:5]
    status = "public" if args.public else "draft"

    payload = {
        "title": title,
        "contentFormat": "markdown",
        "content": body,
        "tags": tags,
        "publishStatus": status,
    }

    if args.dry_run:
        print(
            json.dumps(
                {
                    "title": title,
                    "tags": tags,
                    "publishStatus": status,
                    "contentChars": len(body),
                },
                indent=2,
            )
        )
        return 0

    token = os.environ.get("MEDIUM_TOKEN") or os.environ.get("MEDIUM_API_TOKEN")
    if not token:
        raise SystemExit(
            "MEDIUM_TOKEN is not set. Export a Medium integration token first:\n"
            "  export MEDIUM_TOKEN='...'   # never commit this"
        )

    me = _request(f"{API}/me", token)
    user_id = (me.get("data") or {}).get("id")
    if not user_id:
        raise SystemExit("could not resolve the Medium user id from /me")

    post = _request(f"{API}/users/{user_id}/posts", token, "POST", payload)
    data = post.get("data") or {}
    print(f"Saved as {status}: {data.get('url', '(no url returned)')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
