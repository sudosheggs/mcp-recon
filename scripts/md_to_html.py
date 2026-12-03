#!/usr/bin/env python3
"""Convert the Medium writeup Markdown to a paste-ready HTML page.

    python scripts/md_to_html.py

No third-party dependencies. Medium's editor accepts rich text pasted from a
browser, so open docs/medium-writeup.html, select all, copy, and paste.
"""

from __future__ import annotations

import html
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "docs" / "medium-writeup.md"
DST = ROOT / "docs" / "medium-writeup.html"


def inline(text: str) -> str:
    text = html.escape(text)
    text = re.sub(r"!\[([^\]]*)\]\(([^)]+)\)", r'<img alt="\1" src="\2">', text)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    return text


def convert(markdown: str) -> str:
    lines = markdown.splitlines()
    out: list[str] = []
    i = 0
    in_code = False
    code_buf: list[str] = []
    list_type: str | None = None

    def close_list() -> None:
        nonlocal list_type
        if list_type:
            out.append(f"</{list_type}>")
            list_type = None

    while i < len(lines):
        line = lines[i]

        if line.startswith("```"):
            if not in_code:
                in_code = True
                code_buf = []
            else:
                in_code = False
                out.append("<pre><code>" + html.escape("\n".join(code_buf)) + "</code></pre>")
            i += 1
            continue

        if in_code:
            code_buf.append(line)
            i += 1
            continue

        if line.strip() == "---":
            close_list()
            out.append("<hr>")
            i += 1
            continue

        if not line.strip():
            close_list()
            i += 1
            continue

        heading = re.match(r"^(#{1,3}) (.*)$", line)
        if heading:
            close_list()
            level = len(heading.group(1))
            out.append(f"<h{level}>{inline(heading.group(2))}</h{level}>")
            i += 1
            continue

        bullet = re.match(r"^- (.*)$", line)
        if bullet:
            if list_type != "ul":
                close_list()
                out.append("<ul>")
                list_type = "ul"
            out.append(f"<li>{inline(bullet.group(1))}</li>")
            i += 1
            continue

        numbered = re.match(r"^\d+\. (.*)$", line)
        if numbered:
            if list_type != "ol":
                close_list()
                out.append("<ol>")
                list_type = "ol"
            out.append(f"<li>{inline(numbered.group(1))}</li>")
            i += 1
            continue

        close_list()
        buf = [line.strip()]
        i += 1
        while i < len(lines) and lines[i].strip() and not re.match(
            r"^(#{1,3} |```|---$|- |\d+\. )", lines[i]
        ):
            buf.append(lines[i].strip())
            i += 1
        out.append("<p>" + inline(" ".join(buf)) + "</p>")

    return "\n".join(out)


def main() -> None:
    body = convert(SRC.read_text(encoding="utf-8"))
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Your AI Assistant Can Read /etc/passwd</title>
<style>
body {{ max-width: 720px; margin: 40px auto; padding: 0 20px;
  font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-size: 19px; line-height: 1.6; color: #1a1a1a; }}
h1 {{ font-size: 2.1em; line-height: 1.2; margin-bottom: .2em; }}
h2 {{ font-size: 1.45em; margin-top: 1.8em; }}
h3 {{ font-size: 1.2em; }}
img {{ max-width: 100%; border-radius: 6px; }}
pre {{ background: #f4f4f4; padding: 14px 16px; border-radius: 6px; overflow-x: auto;
  font-size: 15px; line-height: 1.45; }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
p code, li code {{ background: #f0f0f0; padding: 1px 5px; border-radius: 4px; font-size: .9em; }}
a {{ color: #1a73e8; }}
hr {{ border: none; border-top: 1px solid #ddd; margin: 2em 0; }}
</style></head>
<body>
{body}
</body></html>
"""
    DST.write_text(page, encoding="utf-8")
    print("wrote", DST)


if __name__ == "__main__":
    main()
