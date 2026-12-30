"""Check relative file links in the repository documentation."""

import re
from pathlib import Path
from urllib.parse import unquote, urlsplit


def main():
    failed = []
    count = 0
    for doc in (Path("README.md"), Path("USAGE.md"), *Path("docs").rglob("*.md")):
        fenced = False
        for line_num, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            if line.startswith("```"):
                fenced = not fenced
            if fenced:
                continue
            for href in re.findall(r"\]\(([^)]+)\)", line):
                url = urlsplit(href.strip("<>"))
                if url.scheme or not url.path:
                    continue
                count += 1
                if not (doc.parent / unquote(url.path)).is_file():
                    failed.append(f"{doc}:{line_num} {href}")
    if failed:
        raise SystemExit("\n".join(failed))
    print(f"Checked {count} local file links")


if __name__ == "__main__":
    main()
