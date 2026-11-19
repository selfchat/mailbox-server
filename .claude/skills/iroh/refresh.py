"""Rebuild references/ from the iroh docs (https://docs.iroh.computer).

The site publishes every page in one file, llms-full.txt, and an index with
one-line descriptions, llms.txt. This splits the first into one file per page
(references/<path>.md, mirroring the site) and writes references/INDEX.md from
the second.

    python .claude/skills/iroh/refresh.py

Run from anywhere; it writes next to itself. Needs network access. Then
review the diff, and update the snapshot date in SKILL.md.
"""

import html
import re
import shutil
import sys
import urllib.request
from pathlib import Path

SITE = "https://docs.iroh.computer"
HERE = Path(__file__).resolve().parent
OUT = HERE / "references"


def fetch(name: str) -> str:
    req = urllib.request.Request(f"{SITE}/{name}", headers={"User-Agent": "docs-snapshot"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8")


# Pages the export leaves empty because they only embed another site's API docs.
API_PAGES = {
    "rust-api": "https://docs.rs/iroh",
    "python-api": "https://github.com/n0-computer/iroh-ffi",
    "swift-api": "https://github.com/n0-computer/iroh-ffi",
    "kotlin-api": "https://github.com/n0-computer/iroh-ffi",
    "js-api": "https://github.com/n0-computer/iroh-ffi",
}


def page_text(path: str) -> str:
    """The visible text of a rendered page, for pages the export leaves empty."""
    raw = fetch(path)
    m = re.search(r"<article.*?</article>", raw, re.S) or re.search(r"<main.*?</main>", raw, re.S)
    body = re.sub(r"<script.*?</script>|<style.*?</style>", "", m.group(0) if m else "", flags=re.S)
    body = re.sub(r"</(p|div|li|h[1-6]|tr|section)>|<br\s*/?>", "\n", body)
    body = html.unescape(re.sub(r"<[^>]+>", " ", body))
    lines = (re.sub(r"[ \t]+", " ", line).strip() for line in body.splitlines())
    return "\n".join(line for line in lines if line)


def pages(full: str):
    """(path, title, body) for each page: a '# Title' line, then 'Source: <url>'."""
    starts = list(re.finditer(rf"^# (.+)\nSource: {re.escape(SITE)}/?(\S*)\n", full, re.M))
    for i, m in enumerate(starts):
        end = starts[i + 1].start() if i + 1 < len(starts) else len(full)
        body = full[m.end():end].strip("\n")
        yield (m.group(2) or "index"), m.group(1).strip(), body


def main() -> None:
    full, index = fetch("llms-full.txt"), fetch("llms.txt")
    found = list(pages(full))
    if len(found) < 20:
        sys.exit(f"Only {len(found)} pages found; the export's format may have changed. Nothing written.")
    if OUT.exists():
        shutil.rmtree(OUT)
    for path, title, body in found:
        if not body.strip():
            if path in API_PAGES:
                body = f"The site embeds external API docs here. Read them at {API_PAGES[path]}"
            else:
                body = "(Text taken from the rendered page; the export leaves it empty.)\n\n" + page_text(path)
        f = OUT / f"{path}.md"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"# {title}\nSource: {SITE}/{path}\n\n{body}\n", encoding="utf-8")

    # The index, grouped as the site groups it, pointing at the local files.
    written = {p for p, _, _ in found}
    lines = [
        "# iroh docs: index",
        "",
        f"Every page of {SITE}, one file each. A link to `{SITE}/<path>` is `<path>.md` here.",
        "",
    ]
    for line in index.splitlines():
        m = re.match(rf"- \[(.+?)\]\({re.escape(SITE)}/(\S+?)\.md\)(?::\s*(.*))?", line)
        if m:
            title, path, desc = m.group(1), m.group(2), m.group(3)
            local = path if path in written else path.removesuffix("/index")
            mark = "" if local in written else " (not in the export)"
            lines.append(f"- [{title}]({local}.md){': ' + desc if desc else ''}{mark}")
        elif line.startswith("#"):
            lines += ["", line.replace("# ", "## ", 1) if line.startswith("# ") else line, ""]
    (OUT / "INDEX.md").write_text("\n".join(lines).strip() + "\n", encoding="utf-8")
    print(f"{len(found)} pages written to {OUT}")


if __name__ == "__main__":
    main()
