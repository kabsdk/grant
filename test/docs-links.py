"""Check every local link and anchor in the documentation.

Web links are not fetched. Markdown anchors follow GitHub's heading slugs, so a
link that works here works when the page is viewed on GitHub. Links to the
manual, https://kabsdk.github.io/grant/#..., are checked against the ids in
website/index.html wherever they appear in the repository.
"""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANUAL = ROOT / "website" / "index.html"
MANUAL_URL = re.compile(r"https://kabsdk\.github\.io/grant/(?:#([\w-]+))?")
PAGES = sorted([*(ROOT / name for name in ("README.md", "AGENTS.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md")),
                *(ROOT / "documentation").rglob("*.md"),
                *(ROOT / "examples").rglob("*.md")])
LINK = re.compile(r"\[(?:[^\]\\]|\\.)*\]\(([^)\s]+)\)")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")


def without_code(text):
    # Links inside fenced blocks or inline code are examples, not links.
    text = re.sub(r"^```.*?^```", "", text, flags=re.S | re.M)
    return re.sub(r"`[^`\n]*`", "", text)


def anchors(page):
    seen, found = {}, set()
    text = re.sub(r"^```.*?^```", "", page.read_text(), flags=re.S | re.M)
    for line in text.splitlines():
        match = HEADING.match(line)
        if not match:
            continue
        title = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", match.group(2))
        slug = re.sub(r"[^\w\- ]", "", title.lower()).replace(" ", "-")
        count = seen.get(slug, 0)
        seen[slug] = count + 1
        found.add(slug if count == 0 else f"{slug}-{count}")
    return found


problems = []

manual = MANUAL.read_text()
ids = re.findall(r'\sid="([^"]+)"', manual)
problems += [f"website/index.html: id {i} appears more than once" for i in sorted(set(ids)) if ids.count(i) > 1]
problems += [f"website/index.html: #{ref}: no such id" for ref in sorted(set(re.findall(r'href="#([^"]*)"', manual)) - set(ids))]
for target in re.findall(r'<(?:a|img|link|script)\b[^>]*?\s(?:href|src)="([^"]+)"', manual):
    if re.match(r"[a-z]+:|#", target):
        continue
    if not (MANUAL.parent / target.partition("#")[0]).exists():
        problems.append(f"website/index.html: {target}: no such file")

files = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
for name in files:
    path = ROOT / name
    if not path.is_file() or path == MANUAL:
        continue
    try:
        text = path.read_text()
    except UnicodeDecodeError:
        continue
    for fragment in MANUAL_URL.findall(text):
        if fragment and fragment not in ids:
            problems.append(f"{name}: the manual's #{fragment}: no such section")

for page in PAGES:
    for target in LINK.findall(without_code(page.read_text())):
        if re.match(r"[a-z]+:", target):
            continue
        path, _, fragment = target.partition("#")
        resolved = (page.parent / path).resolve() if path else page
        name = page.relative_to(ROOT)
        if not resolved.exists():
            problems.append(f"{name}: {target}: no such file")
        elif fragment and resolved.suffix == ".md" and fragment not in anchors(resolved):
            problems.append(f"{name}: {target}: no such heading")

for problem in problems:
    print(problem)
if problems:
    sys.exit(1)
print(f"Checked links in {len(PAGES)} pages, the manual's {len(ids)} ids, and links to it.")
