"""Check relative links and heading fragments in the project guides."""

import re
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"(?<!!)\[[^\]\n]+\]\(([^\s)]+)\)")
HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
FENCE = re.compile(r"^\s{0,3}(`{3,}|~{3,})(.*)$")


def markdown_lines(path):
    fence = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        marker = FENCE.match(line)
        if fence:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = None
        elif marker:
            fence = marker[1]
        else:
            yield number, line


def heading_ids(lines):
    counts = Counter()
    result = set()
    for _, line in lines:
        heading = HEADING.match(line)
        if heading:
            slug = re.sub(r"[^\w -]", "", heading[1].lower()).replace(" ", "-")
            occurrence = counts[slug]
            result.add(f"{slug}-{occurrence}" if occurrence else slug)
            counts[slug] += 1
    return result


def main():
    files = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
    errors = []
    for source in files:
        for number, line in markdown_lines(source):
            for match in LINK.finditer(line):
                destination = urlsplit(match[1])
                if destination.scheme or destination.netloc:
                    continue
                target = source.parent / unquote(destination.path) if destination.path else source
                fragment = unquote(destination.fragment)
                if not target.exists() or (fragment and target.suffix == ".md" and
                                           fragment not in heading_ids(markdown_lines(target))):
                    errors.append(f"{source.relative_to(ROOT)}:{number}: {match[1]}")
    if errors:
        raise SystemExit("Broken documentation links\n" + "\n".join(errors))


if __name__ == "__main__":
    main()
