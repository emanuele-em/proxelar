#!/usr/bin/env python3
"""Credit unattributed [Unreleased] changelog entries to their pull requests.

Every bullet under [Unreleased] that has no pull request reference yet is
traced with `git blame` to the commit that last changed it, and the GitHub API
gives the merged pull request that commit came from. The bullet then gets
" ([#N](url) by @author)", in the format the rest of CHANGELOG.md uses.

Each run looks at every entry, not only the ones the latest merge added, so a
run that could not reach the API is made up by the next one.

Exit status: 0 when every entry is attributed, 2 when some entries could not
be traced (the others are still written), 1 on any other error.
"""

import argparse
import json
import re
import subprocess
import sys
import time

# A bullet already credits a pull request when it links "[#N]" or says "(#N".
REFERENCE = re.compile(r"\[#\d+\]|\(#\d+")
BLAME_HEADER = re.compile(r"^([0-9a-f]{40}) \d+ (\d+)")
LOOKUP_ATTEMPTS = 5


def git(*args):
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, check=True
    ).stdout


def unreleased_range(lines):
    """Return the 0-based [start, end) range of lines in [Unreleased]."""
    start = None
    for index, line in enumerate(lines):
        if line.startswith("## [Unreleased]"):
            start = index + 1
        elif start is not None and line.startswith("## ["):
            return start, index
    if start is None:
        raise SystemExit("CHANGELOG.md has no [Unreleased] section")
    return start, len(lines)


def blame(rev, path):
    """Map each 1-based line number to the commit that last changed it."""
    commits = {}
    for line in git("blame", "--porcelain", rev, "--", path).splitlines():
        match = BLAME_HEADER.match(line)
        if match:
            commits[int(match.group(2))] = match.group(1)
    return commits


def merged_pull_request(repo, sha):
    """Return the merged pull request that produced `sha`, or None.

    The commit-to-pull-request lookup can come back empty for a while after a
    merge or during a GitHub incident, so empty answers are retried.
    """
    for attempt in range(LOOKUP_ATTEMPTS):
        result = subprocess.run(
            ["gh", "api", f"repos/{repo}/commits/{sha}/pulls"],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            pulls = json.loads(result.stdout)
            exact = [p for p in pulls if p.get("merge_commit_sha") == sha]
            merged = exact or [p for p in pulls if p.get("merged_at")]
            if merged:
                return merged[0]
        if attempt + 1 < LOOKUP_ATTEMPTS:
            time.sleep(5 * 2**attempt)
    return None


def credit(pull):
    author = pull["user"]["login"]
    by = "" if author.endswith("[bot]") else f" by @{author}"
    return f" ([#{pull['number']}]({pull['html_url']}){by})"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True, help="owner/name on GitHub")
    parser.add_argument("--rev", default="HEAD", help="revision to read")
    parser.add_argument("--changelog", default="CHANGELOG.md")
    parser.add_argument("--output", help="file to write (default: --changelog)")
    parser.add_argument("--summary", help="file to write the credited PR list to")
    args = parser.parse_args()

    text = git("show", f"{args.rev}:{args.changelog}")
    lines = text.split("\n")
    start, end = unreleased_range(lines)
    commits = blame(args.rev, args.changelog)

    pulls_by_sha = {}
    credited = {}
    untraced = []
    for index in range(start, end):
        line = lines[index]
        if not line.startswith("- ") or REFERENCE.search(line):
            continue
        sha = commits.get(index + 1)
        if sha not in pulls_by_sha:
            pulls_by_sha[sha] = sha and merged_pull_request(args.repo, sha)
        pull = pulls_by_sha[sha]
        if not pull:
            untraced.append((index + 1, sha, line))
            continue
        lines[index] = line.rstrip() + credit(pull)
        credited[pull["number"]] = pull

    with open(args.output or args.changelog, "w", encoding="utf-8") as file:
        file.write("\n".join(lines))

    if args.summary:
        with open(args.summary, "w", encoding="utf-8") as file:
            for number in sorted(credited):
                pull = credited[number]
                file.write(f"- #{number} by @{pull['user']['login']}\n")

    for number in sorted(credited):
        print(f"credited #{number}")
    for line_number, sha, line in untraced:
        print(
            f"::warning file={args.changelog},line={line_number}::"
            f"no merged pull request found for commit {sha}: {line[:80]}",
            file=sys.stderr,
        )
    return 2 if untraced else 0


if __name__ == "__main__":
    sys.exit(main())
