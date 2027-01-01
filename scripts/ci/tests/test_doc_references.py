# SPDX-License-Identifier: Apache-2.0
"""The pages and headings that bhf's code names exist.

Messages of the program, comments, scripts and workflows send a reader to a
page (docs/windows.md) or to a heading of one (docs/auto.md#discovery). A page
that moves or a heading that changes leaves them pointing at nothing, and no
link checker reads source code.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[3]
SOURCES = ["crates", "scripts", "editors", "docker", "Dockerfile", ".github", "benchmarks", "examples"]
# A repository path, not the tail of a URL or of a longer path, save for the
# `../` of a path relative to a crate.
REFERENCE = re.compile(r"(?:(?<![\w/.-])|(?<=\.\./))(docs/[\w./-]+\.md)(?:#([\w-]+))?")
# A page of an older release, cited by its tag on the same line.
OLD_RELEASE = re.compile(r"at tag \d+\.\d+")

_spec = importlib.util.spec_from_file_location("check_doc_links", ROOT / "scripts/check-doc-links.py")
check_doc_links = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_doc_links)


def references(text: str) -> list[tuple[int, str, str | None]]:
    """(line, page, heading) for each page that `text` names."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        if OLD_RELEASE.search(line):
            continue
        found += [(number, match[1], match[2]) for match in REFERENCE.finditer(line)]
    return found


def sources() -> list[Path]:
    listed = subprocess.run(["git", "ls-files", "-z", *SOURCES], cwd=ROOT, capture_output=True, text=True,
                            check=True).stdout.split("\0")
    # A Markdown file's links are the link checker's, and tests name pages of
    # their own making.
    return [ROOT / name for name in listed
            if name and not name.endswith(".md") and "tests" not in Path(name).parts
            and name != "crates/spdx_check/src/lib.rs" and (ROOT / name).is_file()]


class DocReferenceTests(unittest.TestCase):
    def test_every_page_and_heading_that_the_code_names_exists(self):
        missing, seen = [], 0
        for source in sources():
            try:
                text = source.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            for line, page, heading in references(text):
                seen += 1
                path = ROOT / page
                if not path.is_file():
                    missing.append(f"{source.relative_to(ROOT)}:{line}: {page}")
                elif heading and heading not in check_doc_links.anchors(path.read_text(encoding="utf-8")):
                    missing.append(f"{source.relative_to(ROOT)}:{line}: {page}#{heading}")
        self.assertGreater(seen, 20, "the scan finds the references")
        self.assertEqual(missing, [], "\n" + "\n".join(missing))

    def test_urls_and_old_releases_are_not_references(self):
        text = ('"see docs/auto.md#discovery"\n'
                "https://example.com/docs/rules/widget.md\n"
                "the class (docs/old-page.md at tag 0.7.1)\n"
                'join("../../docs/cli.md")\n')
        self.assertEqual(references(text), [(1, "docs/auto.md", "discovery"), (4, "docs/cli.md", None)])


if __name__ == "__main__":
    unittest.main()
