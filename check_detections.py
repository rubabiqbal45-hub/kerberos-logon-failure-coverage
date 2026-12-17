"""Minimal structural check for the Sigma YAML files (PyYAML unavailable on this machine).

Handles folded/literal block scalars and Sigma field modifiers (Field|modifier: value).
"""
import glob
import re

KEY_RE = re.compile(r"^[\w\-\.\|]+\s*:(\s|$)")


def check(path):
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()

    problems = []
    block_indent = None   # indent of a block scalar's parent key
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        if "\t" in line:
            problems.append(f"{n}: tab character")
            continue
        indent = len(line) - len(line.lstrip())
        s = line.strip()

        # inside a folded/literal block: only indentation matters
        if block_indent is not None:
            if indent > block_indent:
                continue
            block_indent = None

        if indent % 2:
            problems.append(f"{n}: odd indent {indent}")

        if s.endswith(">") or s.endswith("|") or s.endswith(">-") or s.endswith("|-"):
            block_indent = indent
            continue

        if s.startswith("- ") or s == "-" or KEY_RE.match(s):
            continue

        problems.append(f"{n}: unexpected line: {s[:60]}")

    top = {l.split(":", 1)[0].strip() for l in lines if l and not l.startswith((" ", "\t", "-"))}
    for required in ("title", "id", "level"):
        if required not in top:
            problems.append(f"missing top-level key '{required}'")
    if not ({"logsource", "detection"} <= top or "correlation" in top):
        problems.append("needs logsource+detection, or correlation")

    return problems


total = 0
for f in sorted(glob.glob("sigma/*.yml")):
    probs = check(f)
    total += len(probs)
    status = "PASS" if not probs else "FAIL"
    print(f"{f:46} {status}")
    for p in probs:
        print(f"    {p}")

print(f"\nproblems: {total}")
