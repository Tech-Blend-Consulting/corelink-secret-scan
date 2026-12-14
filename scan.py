#!/usr/bin/env python3
"""CoreLink secret scan: finds leaked keys and credentials in a git repository.

Runs as a GitHub Action (see action.yml) or a pre-commit hook
(see .pre-commit-hooks.yaml). Standard library only, so it needs nothing
installed beyond Python 3.8+ and git.

It never prints a full secret. Every value it reports is redacted to its
first four characters and its length.

Modes:
  --diff BASE   scan only lines added since BASE (pull requests)
  --staged      scan only lines staged for commit (pre-commit)
  --all         scan every tracked file (default)
  FILE ...      scan the named files
"""

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass

SEVERITIES = {"medium": 1, "high": 2, "critical": 3}
MAX_FILE_BYTES = 1_000_000
ALLOW_MARKER = "corelink-scan:allow"
IGNORE_FILE = ".corelink-scan-ignore"
# Values that are documentation, not secrets.
PLACEHOLDER_HINTS = ("EXAMPLE", "example", "xxxxxxxx", "XXXXXXXX", "your-", "your_",
                     "YOUR_", "<", ">", "${", "{{", "changeme", "dummy", "placeholder")
# Credentials in a URL that points at the developer's own machine are local
# development defaults, not leaks.
LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "[::1]", "host.docker.internal")
URL_PATTERNS = ("Connection String", "Service URL With Password", "Basic Auth URL")
TRIAL_URL = ("https://usecorelink.com/create-account?trial=1"
             "&utm_source=github&utm_medium=secret-scan-action")
DEFAULT_EXCLUDES = ("*.lock", "package-lock.json", "go.sum", "*.min.js", "*.map",
                    "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico", "*.pdf", "*.zip",
                    "*.woff", "*.woff2", "*.ttf", "*.svg")


@dataclass
class Pattern:
    name: str
    regex: "re.Pattern"
    severity: str


@dataclass
class Finding:
    path: str
    line: int
    pattern: str
    severity: str
    redacted: str


def load_patterns(path):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return [Pattern(p["name"], re.compile(p["regex"]), p["severity"]) for p in data["patterns"]]


def redact(value):
    value = value.strip()
    return f"{value[:4]}... ({len(value)} chars)"


def is_placeholder(value):
    return any(h in value for h in PLACEHOLDER_HINTS)


def is_local(match_and_rest):
    """True when the URL's host (the text after the first @) is the local machine."""
    _, at, host = match_and_rest.partition("@")
    return bool(at) and host.lower().startswith(LOCAL_HOSTS)


def scan_line(path, lineno, text, patterns):
    if ALLOW_MARKER in text:
        return []
    found = []
    for p in patterns:
        for m in p.regex.finditer(text):
            value = m.group(0)
            if is_placeholder(value):
                continue
            if p.name in URL_PATTERNS and is_local(value + text[m.end():]):
                continue
            found.append(Finding(path, lineno, p.name, p.severity, redact(value)))
            break  # one finding per pattern per line is enough
    return found


def git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def load_excludes(root, extra):
    globs = list(DEFAULT_EXCLUDES) + [g for g in extra if g]
    ignore = os.path.join(root, IGNORE_FILE)
    if os.path.exists(ignore):
        with open(ignore, encoding="utf-8") as f:
            globs += [l.strip() for l in f if l.strip() and not l.startswith("#")]
    return globs


def excluded(path, globs):
    name = os.path.basename(path)
    return any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(name, g) for g in globs)


def read_text(path):
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if b"\0" in data[:8192]:
        return None  # binary
    return data.decode("utf-8", errors="replace")


def scan_files(paths, patterns, globs):
    findings = []
    for path in paths:
        if excluded(path, globs):
            continue
        text = read_text(path)
        if text is None:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            findings += scan_line(path, i, line, patterns)
    return findings


def parse_added_lines(diff_text):
    """Yield (path, line_number, text) for every added line of a unified diff."""
    path, lineno = None, 0
    hunk = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
    for raw in diff_text.splitlines():
        if raw.startswith("+++ "):
            target = raw[4:]
            path = None if target == "/dev/null" else target[2:] if target.startswith("b/") else target
            continue
        m = hunk.match(raw)
        if m:
            lineno = int(m.group(1))
            continue
        if path is None or raw.startswith("--- "):
            continue
        if raw.startswith("+"):
            yield path, lineno, raw[1:]
            lineno += 1
        elif not raw.startswith("-") and not raw.startswith("\\"):
            lineno += 1


def scan_diff(diff_text, patterns, globs):
    findings = []
    for path, lineno, text in parse_added_lines(diff_text):
        if not excluded(path, globs):
            findings += scan_line(path, lineno, text, patterns)
    return findings


def diff_against(base):
    try:
        return git("diff", "--no-color", "--no-ext-diff", "-U0", f"{base}...HEAD").decode("utf-8", "replace")
    except subprocess.CalledProcessError:
        # No merge base (shallow clone): compare trees directly.
        return git("diff", "--no-color", "--no-ext-diff", "-U0", base, "HEAD").decode("utf-8", "replace")


def esc_data(s):
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def esc_prop(s):
    return esc_data(s).replace(":", "%3A").replace(",", "%2C")


def annotate(findings, fail_rank):
    for f in findings:
        level = "error" if fail_rank and SEVERITIES[f.severity] >= fail_rank else "warning"
        print(f"::{level} file={esc_prop(f.path)},line={f.line},title={esc_prop('Possible ' + f.pattern)}::"
              f"{esc_data(f'{f.pattern} ({f.severity}): {f.redacted}. Rotate it, then remove it from the code.')}")


def summary_markdown(findings, scope):
    lines = ["## CoreLink secret scan", ""]
    if not findings:
        lines += [f"No leaked keys found in {scope}.", ""]
    else:
        lines += [f"Found {len(findings)} possible secret(s) in {scope}.", "",
                  "| Severity | Type | Location | Value |", "| --- | --- | --- | --- |"]
        order = sorted(findings, key=lambda f: (-SEVERITIES[f.severity], f.path, f.line))
        for f in order[:200]:
            lines.append(f"| {f.severity} | {f.pattern} | `{f.path}:{f.line}` | `{f.redacted}` |")
        if len(findings) > 200:
            lines.append(f"| | | {len(findings) - 200} more | |")
        lines += ["", "A key that reached git history is exposed even after you delete the line. "
                  "Rotate it with the provider first, then remove it.", ""]
    lines += ["---", "",
              "This check sees one repository at a time. CoreLink Identity scans every repository "
              "in your organization on a schedule, checks which keys are still live, and tracks "
              f"each one until it is rotated. [Start a free trial]({TRIAL_URL}).", ""]
    return "\n".join(lines)


def write_sarif(path, findings, fail_rank):
    rules = sorted({f.pattern for f in findings})
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "CoreLink secret scan", "informationUri": "https://usecorelink.com",
                                "rules": [{"id": r, "shortDescription": {"text": f"Possible {r}"}} for r in rules]}},
            "results": [{
                "ruleId": f.pattern,
                "level": "error" if fail_rank and SEVERITIES[f.severity] >= fail_rank else "warning",
                "message": {"text": f"{f.pattern} ({f.severity}): {f.redacted}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                                                    "region": {"startLine": f.line}}}],
            } for f in findings],
        }],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Scan a git repository for leaked keys.")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--diff", metavar="BASE", help="scan only lines added since BASE")
    mode.add_argument("--staged", action="store_true", help="scan only staged lines")
    mode.add_argument("--all", action="store_true", help="scan every tracked file (default)")
    ap.add_argument("--fail-on", default="high", choices=["medium", "high", "critical", "none"],
                    help="lowest severity that fails the run (default high)")
    ap.add_argument("--exclude", action="append", default=[], help="glob to skip, repeatable")
    ap.add_argument("--patterns", default=os.path.join(here, "patterns.json"))
    ap.add_argument("--sarif", help="also write findings as SARIF to this path")
    ap.add_argument("--github", action="store_true", help="emit GitHub annotations, summary and outputs")
    ap.add_argument("files", nargs="*")
    args = ap.parse_args(argv)

    patterns = load_patterns(args.patterns)
    root = git("rev-parse", "--show-toplevel").decode().strip()
    os.chdir(root)
    globs = load_excludes(root, args.exclude)

    if args.diff:
        findings, scope = scan_diff(diff_against(args.diff), patterns, globs), "the lines this change adds"
    elif args.staged:
        diff = git("diff", "--cached", "--no-color", "--no-ext-diff", "-U0").decode("utf-8", "replace")
        findings, scope = scan_diff(diff, patterns, globs), "the staged changes"
    elif args.files:
        findings, scope = scan_files(args.files, patterns, globs), "the named files"
    else:
        tracked = [p for p in git("ls-files", "-z").decode("utf-8", "replace").split("\0") if p]
        findings, scope = scan_files(tracked, patterns, globs), "the repository"

    fail_rank = SEVERITIES.get(args.fail_on, 0)
    failing = [f for f in findings if fail_rank and SEVERITIES[f.severity] >= fail_rank]

    if args.sarif:
        write_sarif(args.sarif, findings, fail_rank)
    if args.github:
        annotate(findings, fail_rank)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a", encoding="utf-8") as fh:
                fh.write(summary_markdown(findings, scope))
        out = os.environ.get("GITHUB_OUTPUT")
        if out:
            with open(out, "a", encoding="utf-8") as fh:
                fh.write(f"findings={len(findings)}\nfailing={len(failing)}\n")
    else:
        for f in sorted(findings, key=lambda f: (f.path, f.line)):
            print(f"{f.path}:{f.line}: {f.severity}: {f.pattern}: {f.redacted}")
        if findings:
            print(f"\n{len(findings)} possible secret(s). Rotate any real key before removing it.")
            print(f"Scan every repo in your org continuously with CoreLink Identity: {TRIAL_URL}")
            print(f"Not a secret? Add '{ALLOW_MARKER}' to the line, or the path to {IGNORE_FILE}.")

    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
