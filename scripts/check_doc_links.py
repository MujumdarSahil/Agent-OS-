"""Check every local link in the built docs site and in repo Markdown files (5.7b). No network calls.

1. Built site (default `site/`, after `mkdocs build`): every relative `href` / `src` in every HTML page must point to
   a file in the site, and every `#fragment` must match an `id` in the target page.
2. Repo Markdown files given with --md (README.md, docs/launch/*.md, ...): every relative link must point to an
   existing file or folder in the repository; `#fragment` links into Markdown files are checked against the headings.

External links (http, https, mailto) are listed by count but NOT fetched: the check stays offline.

Usage:
    python scripts/check_doc_links.py [--site site] [--md README.md docs/launch/*.md]
Exit code 1 if any link is broken.
"""

from __future__ import annotations

import argparse
import glob
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]


def _site_base_path() -> str:
    """URL path the site is served under, from ``site_url`` in mkdocs.yml ("/" when unset).

    GitHub Pages serves the site under /<repo>/, so pages that use root-relative links (the 404 page) start them with
    that path. A root-relative link outside it would be broken on the published site.
    """
    m = re.search(r"^site_url:\s*(\S+)\s*$", (ROOT / "mkdocs.yml").read_text(encoding="utf-8"), re.MULTILINE)
    base = urlsplit(m.group(1)).path if m else "/"
    return "/" + base.strip("/") + "/" if base.strip("/") else "/"
EXTERNAL = ("http://", "https://", "mailto:", "data:", "javascript:", "tel:")


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.ids: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if value is None:
                continue
            if name == "id" or (tag == "a" and name == "name"):
                self.ids.add(value)
            if (tag in {"a", "link"} and name == "href") or (tag in {"img", "script", "source"} and name == "src"):
                self.links.append(value)


def _parse(path: Path) -> _Collector:
    c = _Collector()
    c.feed(path.read_text(encoding="utf-8", errors="replace"))
    return c


def check_site(site: Path) -> tuple[list[str], int, int]:
    errors: list[str] = []
    cache: dict[Path, _Collector] = {}
    checked = external = 0
    site_root = site.resolve()
    base = _site_base_path()

    def page(p: Path) -> _Collector:
        if p not in cache:
            cache[p] = _parse(p)
        return cache[p]

    for html in sorted(site_root.rglob("*.html")):
        rel = html.relative_to(site_root)
        for link in page(html).links:
            if link.startswith(EXTERNAL) or link.startswith("//"):
                external += 1
                continue
            parts = urlsplit(link)
            if parts.scheme:
                external += 1
                continue
            checked += 1
            if parts.path.startswith("/"):  # site-root relative (the 404 page uses these)
                if not (parts.path + "/").startswith(base):
                    errors.append(f"{rel}: {link} -> outside the site's base path {base}")
                    continue
                target = (site_root / unquote(parts.path)[len(base):].lstrip("/")).resolve()
                if target.is_dir():
                    target = target / "index.html"
            elif parts.path:
                target = (html.parent / unquote(parts.path)).resolve()
                if target.is_dir():
                    target = target / "index.html"
            else:
                target = html
            try:
                target.relative_to(site_root)
            except ValueError:
                errors.append(f"{rel}: {link} -> outside the site")
                continue
            if not target.exists():
                errors.append(f"{rel}: {link} -> missing {target.relative_to(site_root)}")
                continue
            frag = unquote(parts.fragment)
            if frag and target.suffix == ".html" and frag not in page(target).ids:
                errors.append(f"{rel}: {link} -> no anchor #{frag}")
    return errors, checked, external


_MD_LINK = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
_HEADING = re.compile(r"^#{1,6}\s+(.*?)\s*#*\s*$")


def _slug(text: str) -> str:
    """GitHub-style heading anchor."""
    text = re.sub(r"[`*_~\[\]()]", "", text).strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def _anchors(md: Path) -> set[str]:
    out: set[str] = set()
    in_code = False
    for line in md.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        m = None if in_code else _HEADING.match(line)
        if m:
            out.add(_slug(m.group(1)))
    return out


def check_markdown(files: list[Path]) -> tuple[list[str], int, int]:
    errors: list[str] = []
    checked = external = 0
    for md in files:
        text = md.read_text(encoding="utf-8", errors="replace")
        text = re.sub(r"```.*?```", "", text, flags=re.S)  # links inside code blocks are examples, not links
        rel = md.relative_to(ROOT)
        for m in _MD_LINK.finditer(text):
            link = m.group(1)
            if link.startswith(EXTERNAL):
                external += 1
                continue
            checked += 1
            parts = urlsplit(link)
            target = (md.parent / unquote(parts.path)).resolve() if parts.path else md.resolve()
            if not target.exists():
                errors.append(f"{rel}: {link} -> missing")
                continue
            if parts.fragment and target.suffix == ".md" and parts.fragment not in _anchors(target):
                errors.append(f"{rel}: {link} -> no heading #{parts.fragment}")
    return errors, checked, external


def main() -> int:
    ap = argparse.ArgumentParser(description="Offline link check for the docs site and repo Markdown.")
    ap.add_argument("--site", default="site", help="built MkDocs site folder")
    ap.add_argument("--no-site", action="store_true", help="check only the --md files")
    ap.add_argument("--md", nargs="*", default=[], help="repo Markdown files or globs to check")
    args = ap.parse_args()

    errors: list[str] = []
    if not args.no_site:
        site = ROOT / args.site
        if not site.is_dir():
            print(f"site folder {site} not found: run `python -m mkdocs build --strict` first")
            return 1
        e, c, x = check_site(site)
        errors += e
        print(f"site: {c} local links checked, {x} external links not fetched, {len(e)} broken")
    md_files: list[Path] = []
    for pattern in args.md:
        md_files += [Path(p).resolve() for p in sorted(glob.glob(str(ROOT / pattern)))]
    if md_files:
        e, c, x = check_markdown(md_files)
        errors += e
        print(f"markdown ({len(md_files)} files): {c} local links checked, {x} external links not fetched, "
              f"{len(e)} broken")
    for err in errors:
        print("BROKEN " + err)
    print("OK: no broken local links" if not errors else f"FAILED: {len(errors)} broken local links")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
