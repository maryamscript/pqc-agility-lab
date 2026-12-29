"""Write REPOS.md: every project that was scanned, with files, lines and findings.

    python list_repos.py        (after scan_wide.py before and after)
"""
import json

from common import HERE
from scan_wide import all_repos

LANGUAGE = {"cpp": "C/C++", "python": "Python"}
GROUPS = {
    "test": ("Never seen before the final test", "The accuracy numbers come from these."),
    "improve": ("Used to improve the scanner", "What it missed here was read, and new rules were written. "
                "Not used for the accuracy numbers."),
}


def result(version, name):
    return json.loads((HERE / "results_wide" / version / f"{name}.json").read_text(encoding="utf-8"))


def main():
    repos = all_repos()
    now = {r["name"]: result("after", r["name"]) for r in repos}
    before = {r["name"]: result("before", r["name"]) for r in repos}
    total = {key: sum(r[key] for r in now.values()) for key in ("checked_files", "checked_lines")}
    findings = [f for r in now.values() for f in r["findings"]]
    by_language = {kind: sum(r["lines_by_language"][kind] for r in now.values()) for kind in ("cpp", "python")}
    summary = {
        "projects": len(repos), "files": total["checked_files"], "lines": total["checked_lines"],
        "lines_by_language": by_language, "findings": len(findings),
        "findings_before": sum(len(r["findings"]) for r in before.values()),
        "skipped": sum(len(r["skipped"]) for r in now.values()),
        "known_size_or_curve": sum(f["key_size"] is not None or f["curve"] is not None for f in findings),
        "unknown_algorithm": sum(f["primitive"] == "UNKNOWN" for f in findings),
        "projects_with_findings": sum(bool(r["findings"]) for r in now.values()),
    }
    lines = ["# The projects that were scanned", "",
             f"**{summary['projects']} open-source projects, {summary['files']:,} files, "
             f"{summary['lines']:,} lines of code**, {summary['findings']:,} findings.", "",
             "Lines include comments and blank lines. Each project is fixed at one commit, so anyone",
             "can repeat the scan. The code was downloaded and read, never run. This file is written by",
             "`list_repos.py`; the list itself is in `repos.json` and `repos_wide.json`."]
    for group, (title, note) in GROUPS.items():
        members = sorted((r for r in repos if r["set"] == group), key=lambda r: r["name"].lower())
        lines += ["", f"## {title} ({len(members)})", "", note, "",
                  "| Project | What it is | Language | Commit | Files | Lines | Findings before | Findings now |",
                  "|---|---|---|---|---|---|---|---|"]
        for r in members:
            n = now[r["name"]]
            url = r["url"].removesuffix(".git")
            lines.append(f"| [{r['name']}]({url}) | {r['reason']} | {LANGUAGE[r['main_language']]} | "
                         f"[`{r['commit'][:7]}`]({url}/tree/{r['commit']}) | {n['checked_files']:,} | "
                         f"{n['checked_lines']:,} | {len(before[r['name']]['findings'])} | {len(n['findings'])} |")
        lines.append(f"| **Together** | | | | {sum(now[r['name']]['checked_files'] for r in members):,} | "
                     f"{sum(now[r['name']]['checked_lines'] for r in members):,} | "
                     f"{sum(len(before[r['name']]['findings']) for r in members)} | "
                     f"{sum(len(now[r['name']]['findings']) for r in members)} |")
    skipped = [(name, s["file"], s["reason"]) for name, r in now.items() for s in r["skipped"]]
    lines += ["", f"## Files that could not be read ({len(skipped)})", ""]
    if skipped:
        lines += ["| Project | File | Why |", "|---|---|---|"]
        lines += [f"| {name} | `{file}` | {reason} |" for name, file, reason in skipped]
    else:
        lines.append("None: every Python and C/C++ file was checked, apart from the folders that the")
        lines.append("scanner leaves out, such as `vendor`, `third_party` and `build`.")
    (HERE / "REPOS.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    (HERE / "results_wide" / "summary.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
