"""Prepare a release: bump version, update HISTORY.md and AUTHORS.md.

Usage:
    python prepare_release.py --bump {patch,minor,major}
    python prepare_release.py --version X.Y.Z

Prints the new version to stdout. If GITHUB_OUTPUT is set, also writes
``new_version`` and ``tag_name`` outputs there.
"""

import argparse
import datetime
import os
import re
import subprocess
from pathlib import Path

import tomllib

REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = REPO_ROOT / "pyproject.toml"
HISTORY = REPO_ROOT / "HISTORY.md"
AUTHORS = REPO_ROOT / "AUTHORS.md"

DEV_LEAD_NAME = "Guillaume Pujol"
DEV_LEAD_EMAIL = "guillp.dev@pm.me"


def run(cmd: list[str]) -> str:
    result = subprocess.run(cmd, capture_output=True, text=True, check=True, cwd=REPO_ROOT)
    return str(result.stdout).strip()


def read_current_version() -> tuple[int, int, int]:
    with PYPROJECT.open("rb") as f:
        data = tomllib.load(f)
    version_str: str = data["project"]["version"]
    parts = version_str.split(".")
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def bump_version(current: tuple[int, int, int], bump: str) -> tuple[int, int, int]:
    major, minor, patch = current
    if bump == "patch":
        return (major, minor, patch + 1)
    if bump == "minor":
        return (major, minor + 1, 0)
    if bump == "major":
        return (major + 1, 0, 0)
    raise ValueError(f"unknown bump type: {bump}")


def update_pyproject(new_version: str) -> None:
    content = PYPROJECT.read_text()
    new_content, count = re.subn(
        r'(?m)^version = ".*"$',
        f'version = "{new_version}"',
        content,
        count=1,
    )
    if count != 1:
        raise RuntimeError("could not find version line in pyproject.toml")
    PYPROJECT.write_text(new_content)


def latest_tag() -> str | None:
    try:
        tags = run(["git", "tag", "--sort=-creatordate"]).splitlines()
    except subprocess.CalledProcessError:
        return None
    for tag in tags:
        if re.fullmatch(r"v\d+\.\d+\.\d+", tag):
            return tag
    return None


def merged_prs_since(tag: str | None) -> list[tuple[int, str]]:
    jq_filter = r'.[] | select(.merged_at != null) | "\(.number)|\(.title)"'
    if tag:
        try:
            tag_date = run(["git", "log", "-1", "--format=%cI", tag])
            jq_filter = (
                r'.[] | select(.merged_at != null and .merged_at > "' + tag_date + r'") | "\(.number)|\(.title)"'
            )
        except subprocess.CalledProcessError:
            pass
    cmd = [
        "gh",
        "api",
        "repos/{owner}/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100",
        "--jq",
        jq_filter,
    ]
    try:
        output = run(cmd)
    except subprocess.CalledProcessError:
        return []
    prs: list[tuple[int, str]] = []
    for line in output.splitlines():
        if "|" not in line:
            continue
        num_str, title = line.split("|", 1)
        prs.append((int(num_str), title.strip()))
    return prs


def categorize_pr(title: str) -> str:
    lower = title.lower()
    if lower.startswith(("fix", "feat", "docs", "doc", "ci", "chore", "qa", "bump")):
        prefixes = {
            "fix": "Bug Fixes",
            "feat": "Features",
            "docs": "Documentation",
            "doc": "Documentation",
            "ci": "Maintenance",
            "chore": "Maintenance",
            "qa": "Maintenance",
            "bump": "Maintenance",
        }
        for prefix, category in prefixes.items():
            if lower.startswith(prefix):
                return category
    if "fix:" in lower or "bug" in lower:
        return "Bug Fixes"
    if "feature" in lower:
        return "Features"
    return "Other Changes"


def update_history(new_version: str, tag: str | None) -> None:
    prs = merged_prs_since(tag)
    today = datetime.date.today().isoformat()
    lines = [f"## {new_version} ({today})"]
    if prs:
        categories: dict[str, list[str]] = {}
        for _num, title in prs:
            cat = categorize_pr(title)
            clean_title = re.sub(r"^[a-z]+:\s*", "", title, flags=re.IGNORECASE)
            categories.setdefault(cat, []).append(clean_title)
        order = ["Features", "Bug Fixes", "Documentation", "Maintenance", "Other Changes"]
        for cat in order:
            if cat in categories:
                lines.append(f"\n### {cat}")
                lines.extend(f"- {item}" for item in categories[cat])
    else:
        lines.append("\n- No changes recorded since the last release.")
    lines.append("")
    entry = "\n".join(lines)

    content = HISTORY.read_text()
    lines_existing = content.splitlines(keepends=True)
    insert_at = 1
    for i, line in enumerate(lines_existing):
        if line.startswith("## "):
            insert_at = i
            break
    new_content = "".join(lines_existing[:insert_at]) + entry + "\n" + "".join(lines_existing[insert_at:])
    HISTORY.write_text(new_content)


def update_authors() -> None:
    output = run(["git", "log", "--format=%an <%ae>"])
    contributors: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or "bot" in line.lower():
            continue
        if line in seen:
            continue
        seen.add(line)
        match = re.match(r"^(.*?) <(.*)>$", line)
        if match:
            name, email = match.group(1).strip(), match.group(2).strip()
        else:
            name, email = line, ""
        first_name = DEV_LEAD_NAME.split()[0].lower()
        if email == DEV_LEAD_EMAIL or first_name == name.lower() or first_name in name.lower().split():
            continue
        contributors.append((name, email))
    contributors.sort(key=lambda x: x[0].lower())

    lines = [
        "# Credits",
        "",
        "## Development Lead",
        "",
        f"- {DEV_LEAD_NAME} <{DEV_LEAD_EMAIL}>",
        "",
        "## Contributors",
        "",
    ]
    if contributors:
        for name, email in contributors:
            if email:
                lines.append(f"- {name} <{email}>")
            else:
                lines.append(f"- {name}")
    else:
        lines.append("None yet. Why not be the first?")
    lines.append("")
    AUTHORS.write_text("\n".join(lines))


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare a release")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--bump", choices=["patch", "minor", "major"])
    group.add_argument("--version", help="explicit version, e.g. 1.2.3")
    args = parser.parse_args()

    current = read_current_version()
    new = tuple(int(x) for x in args.version.split(".")) if args.version else bump_version(current, args.bump)
    new_version = ".".join(str(x) for x in new)
    tag_name = f"v{new_version}"

    update_pyproject(new_version)
    tag = latest_tag()
    update_history(new_version, tag)
    update_authors()

    print(new_version)
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with Path(github_output).open("a") as f:
            f.write(f"new_version={new_version}\ntag_name={tag_name}\n")


if __name__ == "__main__":
    main()
