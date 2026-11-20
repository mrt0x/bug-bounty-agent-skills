#!/usr/bin/env python3
"""
validate.py — structural validator for the bug-bounty-agent-skills library.

Checks every skills/<name>/SKILL.md for Agent Skills spec compliance and
library-local hygiene. Pure stdlib, no dependencies.

Exit code 0 = all good (warnings allowed), 1 = at least one ERROR.

Usage:
  python3 scripts/validate.py            # validate ./skills
  python3 scripts/validate.py path/to/skills
"""
from __future__ import annotations
import os
import re
import sys

# Agent Skills spec limits (Anthropic): name <= 64, description <= 1024.
NAME_MAX = 64
DESC_MAX = 1024
DESC_MIN = 40  # a usable trigger description is never shorter than this
NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
# A skill cross-reference written as `some-skill` in backticks.
REF_RE = re.compile(r"`([a-z0-9]+(?:-[a-z0-9]+)+)`")


def parse_frontmatter(text: str):
    """Return (frontmatter_dict, error_or_None). Minimal YAML: scalar +
    folded/literal (>, |, >-, |-) block scalars at the top level."""
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        return None, "file does not start with '---' frontmatter"
    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        return None, "frontmatter '---' is never closed"
    # Doubled delimiter: the line right after the closing --- is another ---
    doubled = end + 1 < len(lines) and lines[end + 1].strip() == "---"
    fm: dict[str, str] = {}
    i = 1
    key_line = re.compile(r"^([A-Za-z0-9_-]+):\s*(.*)$")
    while i < end:
        m = key_line.match(lines[i])
        if not m:
            i += 1
            continue
        key, val = m.group(1), m.group(2).strip()
        if val in (">", "|", ">-", "|-", ">+", "|+"):
            # block scalar: gather more-indented following lines
            block = []
            i += 1
            while i < end and (lines[i].strip() == "" or lines[i].startswith((" ", "\t"))):
                block.append(lines[i].strip())
                i += 1
            fm[key] = " ".join(b for b in block if b).strip()
            continue
        fm[key] = val.strip().strip('"').strip("'")
        i += 1
    fm["__doubled_delimiter__"] = doubled  # type: ignore
    return fm, None


def validate_skill(path: str, dirname: str, all_names: set):
    """Yield (level, message) tuples. level in {'ERROR','WARN'}."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    fm, err = parse_frontmatter(text)
    if err:
        yield "ERROR", err
        return
    if fm.get("__doubled_delimiter__"):
        yield "WARN", "doubled '---' delimiter immediately after frontmatter"

    name = fm.get("name")
    if not name:
        yield "ERROR", "missing 'name' in frontmatter"
    else:
        if name != dirname:
            yield "ERROR", f"name '{name}' != directory '{dirname}'"
        if len(name) > NAME_MAX:
            yield "ERROR", f"name is {len(name)} chars (max {NAME_MAX})"
        if not NAME_RE.match(name):
            yield "ERROR", f"name '{name}' is not lowercase kebab-case"

    desc = fm.get("description")
    if not desc:
        yield "ERROR", "missing 'description' in frontmatter"
    else:
        n = len(desc)
        if n > DESC_MAX:
            yield "ERROR", f"description is {n} chars (max {DESC_MAX})"
        elif n < DESC_MIN:
            yield "WARN", f"description is only {n} chars — add activation triggers"
        low = desc.lower()
        if "use when" not in low and "use at" not in low and "use for" not in low and "use before" not in low and "use once" not in low:
            yield "WARN", "description has no explicit 'Use when/at/for...' trigger clause"

    # Cross-reference check: `some-skill` that looks like a skill but doesn't exist.
    body = text.split("---", 2)[-1]
    for ref in sorted(set(REF_RE.findall(body))):
        # only flag refs that look like our skill namespaces to avoid tool-name noise
        if ref.split("-")[0] in {"web", "api", "android"} or ref in {"methodology", "recon", "reporting"}:
            if ref not in all_names:
                yield "WARN", f"references `{ref}` which is not a skill in this library"


def main(argv):
    root = argv[1] if len(argv) > 1 else "skills"
    if not os.path.isdir(root):
        print(f"error: no skills dir at '{root}'", file=sys.stderr)
        return 2
    dirs = sorted(d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d)))
    all_names = set(dirs)
    errors = warns = 0
    print(f"validating {len(dirs)} skills in {root}/\n")
    for d in dirs:
        skill_md = os.path.join(root, d, "SKILL.md")
        if not os.path.isfile(skill_md):
            print(f"  ERROR {d}: no SKILL.md")
            errors += 1
            continue
        issues = list(validate_skill(skill_md, d, all_names))
        for level, msg in issues:
            print(f"  {level:5} {d}: {msg}")
            if level == "ERROR":
                errors += 1
            else:
                warns += 1
    print(f"\n{len(dirs)} skills — {errors} error(s), {warns} warning(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
