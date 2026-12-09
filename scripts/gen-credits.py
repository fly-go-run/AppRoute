#!/usr/bin/env python3
"""Writes the About panel's credits (HTML) from THIRD_PARTY.md: one entry per `##` or `###` heading of the form
`<project> — <licence>`, with the project address from its `- Project:` line and, for a group of dependencies, the
members from its `- Includes:` line. A heading without ` — <licence>` (our own code, a build-time tool, a parent
heading) is not an entry. Run by the AppRoute target's build (project.yml); usage:
gen-credits.py THIRD_PARTY.md Credits.html"""
import html
import re
import sys


def entries(markdown):
    found, current = [], None
    for line in markdown.splitlines():
        if re.match(r"^#{2,3} ", line):
            heading = re.match(r"^#{2,3} (.+?)\s+—\s+(.+?)\s*$", line)
            current = {"name": heading.group(1), "license": heading.group(2), "url": None, "includes": None} if heading else None
            if current:
                found.append(current)
            continue
        includes = re.match(r"^- Includes:\s*(.+?)\s*$", line)
        if includes and current and not current["includes"]:
            current["includes"] = includes.group(1).rstrip(".")
            continue
        project = re.match(r"^- Project:\s*(https?://[^\s,;)]+)", line)
        if project and current and not current["url"]:
            current["url"] = project.group(1)
    return found


def render(items):
    out = [
        '<html><head><meta charset="utf-8"><style>',
        "body { font: 11px -apple-system, sans-serif; } p { margin: 0 0 6px 0; } .l { color: #888888; }",
        "</style></head><body>",
        "<p><b>第三方软件</b></p>",
    ]
    for item in items:
        # The parenthetical ("Meta branch", "bundled snapshot") is detail for THIRD_PARTY.md, not for the panel.
        name = html.escape(re.sub(r"\s*\([^)]*\)\s*$", "", item["name"]))
        if item["url"]:
            name = f'<a href="{html.escape(item["url"], quote=True)}">{name}</a>'
        detail = f'<br><span class="l">{html.escape(item["includes"])}</span>' if item.get("includes") else ""
        out.append(f'<p>{name}<br><span class="l">{html.escape(item["license"])}</span>{detail}</p>')
    out.append("</body></html>")
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as source:
        items = entries(source.read())
    with open(sys.argv[2], "w", encoding="utf-8") as target:
        target.write(render(items))
