#!/usr/bin/env python3
"""Opengrep (the open Semgrep fork): block security findings a change adds.

    opengrep.py install   download the pinned scanner and rules, once per version
    opengrep.py staged    pre-commit: what is about to be committed, against HEAD
    opengrep.py ci        installs, then compares HEAD with the base of the branch

Only what is new counts: a finding the old version of the file already had, in
the same words, passes. `staged` never blocks because of the scanner itself
(not installed, crashed): it says so and lets the commit through, without using
the network. `ci` fails on all of that.

A false positive takes a comment on the line, or on a comment line of its own
right above it. The rule and the reason are both required:

    // nosemgrep: react-insecure-request -- the test server is on localhost

Standard library only; `install` needs Python 3.11, and an older one skips the
scan in `staged`. To use it in another repository, copy this file and go
through the settings.
"""

from __future__ import annotations  # an older Python has to get as far as skipping

import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

# --- settings per repository ---------------------------------------------------

DEFAULT_BRANCH = "main"

# What to scan, as regular expressions on the path from the root.
INCLUDE = (
    r"\.(py|js|mjs|cjs|jsx|ts|mts|cts|tsx|sh|bash|html)$",
    r"(^|/)(Dockerfile|Containerfile)[^/]*$",
    r"^\.github/.*\.ya?ml$",
)
EXCLUDE: tuple[str, ...] = ()

# Folders of semgrep-rules to use.
RULE_FOLDERS = (
    "python",
    "javascript",
    "typescript",
    "bash",
    "dockerfile",
    "yaml/github-actions",
)

# Security rules at severity ERROR count, and these below it.
EXTRA_RULES = ("eval-detected",)

# Files Opengrep cannot fully parse. Any other one fails CI: the part it skips
# is not scanned.
UNPARSED_OK: tuple[str, ...] = ()

# --- versions --------------------------------------------------------------------

# Renovate opens the version bump; put the new checksum in the same PR:
#   gh release view v<version> -R opengrep/opengrep --json assets \
#     --jq '.assets[] | select(.name == "opengrep_linux_x86").digest'
OPENGREP_VERSION = "2.2.0"
OPENGREP_SHA256 = "c5c4eaa125fb86348107e90faedee4fb8dfcd69b02eede3d035a7dd798e73a74"

# Bumped by hand. Fetched, never copied into a repository: the Semgrep Rules
# License does not allow passing the rules on.
RULES_REPO = "https://github.com/semgrep/semgrep-rules"
RULES_COMMIT = "bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3"

# ---------------------------------------------------------------------------------

CACHE = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "opengrep"
BINARY = CACHE / f"opengrep-{OPENGREP_VERSION}"
# The filter is part of the name, so other settings get their own copy.
_filter = hashlib.sha256(repr((RULE_FOLDERS, EXTRA_RULES)).encode()).hexdigest()[:8]
RULES = CACHE / f"rules-{RULES_COMMIT[:12]}-{_filter}"

ACCEPT = re.compile(r"nosemgrep:\s*([\w.-]+(?:\s*,\s*[\w.-]+)*)\s+--\s+\w")
COMMENT_LINE = re.compile(r"\s*(#|//|/\*|\*|<!--)")
SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
SCRIPT_TYPE = re.compile(r"\btype\s*=\s*[\"']?([^\"'\s>]+)", re.IGNORECASE)
JS_TYPES = {"module", "text/javascript", "application/javascript"}

# (rule, path, first line, last line)
Finding = tuple[str, str, int, int]


class ScanError(Exception):
    """The scan did not run, or not over everything."""


def git(*args: str) -> bytes:
    run = subprocess.run(["git", *args], capture_output=True)
    if run.returncode:
        raise ScanError(f"git {args[0]}: {run.stderr.decode(errors='replace').strip()}")
    return run.stdout


def rev(name: str) -> str | None:
    """The object a name stands for, or None when there is none."""
    run = subprocess.run(["git", "rev-parse", "-q", "--verify", name], capture_output=True)
    return run.stdout.decode().strip() if run.returncode == 0 else None


def outside_git() -> dict[str, str]:
    """The environment without the GIT_DIR and GIT_INDEX_FILE a hook runs with."""
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


# --- install ---------------------------------------------------------------------


def install() -> None:
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise ScanError("only the Linux x86_64 build is pinned here")
    CACHE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as tmp:
        if not BINARY.exists():
            install_binary(Path(tmp) / "opengrep")
        if not RULES.exists():
            install_rules(Path(tmp))
    print(f"opengrep {OPENGREP_VERSION} and its rules are in {CACHE}")


def install_binary(download: Path) -> None:
    url = f"https://github.com/opengrep/opengrep/releases/download/v{OPENGREP_VERSION}/opengrep_linux_x86"
    subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", str(download), url], check=True)
    with download.open("rb") as file:
        found = hashlib.file_digest(file, "sha256").hexdigest()
    if found != OPENGREP_SHA256:
        raise ScanError(f"checksum of {url} is {found}, OPENGREP_SHA256 says {OPENGREP_SHA256}")
    download.chmod(0o755)
    download.replace(BINARY)


def install_rules(tmp: Path) -> None:
    clone, kept = tmp / "clone", tmp / "rules"

    def run(*args: str) -> None:
        subprocess.run(["git", *args], check=True, env=outside_git())

    # By commit, so git itself checks that this is the pinned content.
    run("init", "-q", str(clone))
    run("-C", str(clone), "fetch", "-q", "--depth", "1", RULES_REPO, RULES_COMMIT)
    run("-C", str(clone), "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD")

    # Loading only the files that can matter keeps a commit fast; `scan` still
    # checks severity and category per finding.
    extra = "|".join(map(re.escape, EXTRA_RULES)) or "(?!)"
    counts = re.compile(rf"severity:\s*[\"']?ERROR|\bid:\s*[\"']?({extra})\b")
    security = re.compile(r"category:\s*[\"']?security")
    for folder in RULE_FOLDERS:
        for source in (clone / folder).rglob("*.y*ml"):
            if ".test." in source.name or source.is_symlink():
                continue
            text = source.read_text()
            if counts.search(text) and security.search(text):
                target = kept / source.relative_to(clone)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text)
    if not kept.exists():
        raise ScanError("no rules left after filtering")
    kept.replace(RULES)


# --- scan ------------------------------------------------------------------------


def inline_scripts(html: str) -> str:
    """Only the JavaScript of a page, every character still at its line and column."""
    out, end = [], 0
    for tag in SCRIPT.finditer(html):
        kind = SCRIPT_TYPE.search(tag[1])
        if kind and kind[1].lower() not in JS_TYPES:
            continue
        out += [re.sub(r"[^\n]", " ", html[end : tag.start(2)]), tag[2]]
        end = tag.end(2)
    return "".join(out) + re.sub(r"[^\n]", " ", html[end:])


def scan(files: dict[str, str]) -> tuple[list[Finding], list[str]]:
    """Findings that count, and what went wrong on the way."""
    if not files:
        return [], []
    # Opengrep's JavaScript rules skip scripts inside HTML, so those go in as .js.
    names = {f"{path}.js" if path.endswith(".html") else path: path for path in files}
    with tempfile.TemporaryDirectory() as tmp:
        for name, path in names.items():
            target = Path(tmp, name)
            target.parent.mkdir(parents=True, exist_ok=True)
            text = inline_scripts(files[path]) if name != path else files[path]
            target.write_text(text, encoding="utf-8", newline="")
        # nosem off: `accepted` handles the comment, and wants a reason.
        # nosemgrep: dangerous-subprocess-use-audit -- a list without a shell
        run = subprocess.run(
            # nosemgrep: dangerous-subprocess-use-tainted-env-args -- names only follow `--`
            [BINARY, "scan", "--json", "--quiet", "--disable-nosem", "--taint-intrafile"]
            + ["--config", str(RULES), "--", *names],
            cwd=tmp,
            env=outside_git(),
            capture_output=True,
            timeout=300,
        )
    try:
        report = json.loads(run.stdout)
    except ValueError:
        report = None
    if run.returncode or report is None:
        detail = (run.stderr or run.stdout).decode(errors="replace").strip()
        raise ScanError(f"opengrep exited with {run.returncode}: {detail[-2000:]}")

    # A rule that does not load or a file it cannot read still exits with 0.
    # Not a gap: a rule that reads a workflow's `run:` as Bash and trips on ${{ }}.
    problems = [
        f"{names.get(e.get('path', ''), '')}: {e.get('message', e)}"
        for e in report["errors"]
        if names.get(e.get("path", "")) not in UNPARSED_OK
        and "When parsing a snippet as" not in e.get("message", "")
    ]
    missed = names.keys() - set(report["paths"]["scanned"])
    problems += [f"{names[name]}: not scanned" for name in sorted(missed)]

    findings = set()
    for result in report["results"]:
        rule = result["check_id"].rsplit(".", 1)[-1]
        extra = result["extra"]
        security = extra["metadata"].get("category") == "security"
        if security and (extra["severity"] == "ERROR" or rule in EXTRA_RULES):
            path = names[result["path"]]
            findings.add((rule, path, result["start"]["line"], result["end"]["line"]))
    return sorted(findings, key=lambda f: (f[1], f[2], f[0])), problems


def accepted(finding: Finding, text: str) -> bool:
    rule, _, first, _ = finding
    lines = text.split("\n")
    here = lines[first - 1]
    above = lines[first - 2] if first > 1 else ""
    # A comment behind code above is about that code, not about this line.
    for line in (here, above if COMMENT_LINE.match(above) else ""):
        note = ACCEPT.search(line)
        if note and rule in re.split(r"\s*,\s*", note[1]):
            return True
    return False


def words(finding: Finding, text: str) -> tuple[str, str, str]:
    """What makes a finding the same one after lines moved or were indented."""
    rule, path, first, last = finding
    return rule, path, " ".join(" ".join(text.split("\n")[first - 1 : last]).split())


def only_new(
    findings: list[Finding], files: dict[str, str], before: list[dict[str, str]]
) -> list[Finding]:
    """Leave out what a version before the change already had, as often as it had it."""
    paths = {path for _, path, _, _ in findings}
    known: Counter[tuple[str, str, str]] = Counter()
    for version in before:
        old = {path: text for path, text in version.items() if path in paths}
        found, _ = scan(old)  # a gap here only makes more findings count as new
        known |= Counter(words(f, old[f[1]]) for f in found)
    new = []
    for finding in findings:
        key = words(finding, files[finding[1]])
        if known[key]:
            known[key] -= 1
        else:
            new.append(finding)
    return new


# --- what changed ----------------------------------------------------------------


def relevant(path: str) -> bool:
    return any(re.search(p, path) for p in INCLUDE) and not any(re.search(p, path) for p in EXCLUDE)


def blob(name: str) -> str:
    return git("cat-file", "blob", name).decode("utf-8", errors="replace")


def changed(*diff: str) -> tuple[dict[str, str], dict[str, str]]:
    """New and old text per relevant file; the old one of a renamed file too."""
    fields = git(*diff, "--raw", "-z", "--no-abbrev", "-M").decode(errors="surrogateescape")
    parts = iter(fields.split("\0"))
    new, old = {}, {}
    for meta in parts:
        if not meta:
            break
        _, mode, old_sha, new_sha, status = meta.split()
        path = next(parts)
        if status[0] in "RC":
            path = next(parts)
        # Regular files only: no deletions, symlinks or submodules.
        if not mode.startswith("100") or not relevant(path):
            continue
        new[path] = blob(new_sha)
        if old_sha.strip("0"):
            old[path] = blob(old_sha)
    return new, old


def staged_change() -> tuple[dict[str, str], list[dict[str, str]]]:
    empty_tree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
    new, old = changed("diff-index", "--cached", rev("HEAD") or empty_tree)
    before = [old]
    # Concluding a merge: what the other side already had is not new either.
    if other := rev("MERGE_HEAD"):
        shas = {path: rev(f"{other}:{path}") for path in new}
        before.append({path: blob(sha) for path, sha in shas.items() if sha})
    return new, before


def branch_change() -> tuple[dict[str, str], list[dict[str, str]]]:
    # BASE_SHA is the base of the pull request. A manual run has none and
    # compares with the default branch, or on that branch with the commit before.
    target = os.environ.get("BASE_SHA") or f"origin/{DEFAULT_BRANCH}"
    base = git("merge-base", target, "HEAD").decode().strip()
    if base == rev("HEAD"):
        base = git("rev-parse", "--verify", "HEAD^1").decode().strip()
    print(f"opengrep: comparing with {base[:12]}")
    new, old = changed("diff-tree", "-r", base, "HEAD")
    return new, [old]


# --- commands --------------------------------------------------------------------


def check(files: dict[str, str], before: list[dict[str, str]]) -> tuple[list[Finding], list[str]]:
    findings, problems = scan(files)
    findings = [f for f in findings if not accepted(f, files[f[1]])]
    return only_new(findings, files, before), problems


def report(new: list[Finding], files: dict[str, str]) -> None:
    say(f"{len(new)} new security finding(s):")
    places: dict[tuple[str, int], list[str]] = {}
    for rule, path, first, _ in new:
        places.setdefault((path, first), []).append(rule)
    for (path, line), rules in places.items():
        code = files[path].split("\n")[line - 1].strip()
        print(f"\n  {path}:{line}\n    {code[:160]}", file=sys.stderr)
        print(f"    nosemgrep: {', '.join(rules)} -- <reason>", file=sys.stderr)
    print(
        "\nFix it. If it is a false positive, put the nosemgrep text above in a comment on that\n"
        "line, or on a comment line right above it, with the reason filled in.\n"
        "What a rule means: https://semgrep.dev/r?q=<rule>",
        file=sys.stderr,
    )


def say(text: str) -> None:
    print(f"opengrep: {text}", file=sys.stderr)


def staged() -> int:
    if not (BINARY.exists() and RULES.exists()):
        say("scanner or rules not installed, security scan skipped (CI still runs it)")
        say(f"install them with: python3 {os.path.relpath(__file__)} install")
        return 0
    try:
        files, before = staged_change()
        new, problems = check(files, before)
    except Exception as error:  # the scanner's own trouble never blocks a commit
        say(f"security scan failed and was skipped (CI still runs it): {error}")
        return 0
    for problem in problems:
        say(f"not fully scanned (CI fails on this): {problem}")
    if new:
        report(new, files)
    return 1 if new else 0


def ci() -> int:
    install()
    files, before = branch_change()
    new, problems = check(files, before)
    for problem in problems:
        say(f"not fully scanned: {problem}")
    if new:
        report(new, files)
    if new or problems:
        return 1
    print(f"opengrep: no new security findings in {len(files)} changed file(s)")
    return 0


def main(args: list[str]) -> int:
    if args == ["staged"]:
        return staged()
    if args not in (["install"], ["ci"]):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        if args == ["ci"]:
            return ci()
        install()
    except (ScanError, OSError, subprocess.SubprocessError) as error:
        say(str(error))
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
