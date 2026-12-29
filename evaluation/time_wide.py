"""Time the scanner, one project after the other.

    python time_wide.py all         # how long do all 50 projects take now?
    python time_wide.py compare     # is it faster than commit 18ef486?

"all" is time on the clock, with large projects shared between processor cores
as the command line program does. "compare" is processor time on one core for
the ten largest projects: other programs and the disk hardly change it, and
the two versions take turns. Both write to results_wide/speed.json.
"""
import json
import os
import platform
import subprocess
import sys

from common import HERE, REPOS_DIR
from run_scanners import saved_backend
from scan_wide import BEFORE, all_repos

NOW = str(HERE.parent / "backend")
REPORT = HERE / "results_wide" / "speed.json"


def measure(repo, backend, *extra):
    done = subprocess.run([sys.executable, "-I", "-B", str(HERE / "wide_worker.py"), backend,
                           str(REPOS_DIR / repo["name"]), "1", *extra], capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


def summary(way, field, results):
    seconds = {name: result[field][0] for name, result in results.items()}
    total, lines = sum(seconds.values()), sum(result["checked_lines"] for result in results.values())
    print(f"{way:<15} {total:7.1f} s  {lines:,} lines  {lines / total:,.0f} lines a second", flush=True)
    return {"seconds": round(total, 1), "lines": lines,
            "by_project": {name: round(s, 2) for name, s in seconds.items()}}


def main(what):
    report = json.loads(REPORT.read_text("utf-8")) if REPORT.exists() else {}
    report |= {"cores": os.cpu_count(), "system": platform.system(), "python": platform.python_version()}
    repos = all_repos()
    if what == "all":
        for repo in repos:
            measure(repo, NOW, "auto")          # its only job is to get the files into memory
        report["all_now"] = summary("all_now", "times", {r["name"]: measure(r, NOW, "auto") for r in repos})
    else:
        size = {r["name"]: json.loads((HERE / "results_wide" / "after" / f"{r['name']}.json").read_text("utf-8"))["lines"]
                for r in repos}
        largest = sorted(repos, key=lambda r: -size[r["name"]])[:10]
        before, now, old = str(saved_backend(BEFORE)), {}, {}
        for repo in largest:
            now[repo["name"]] = measure(repo, NOW)
            old[repo["name"]] = measure(repo, before)
        report["largest_now"] = summary("largest_now", "cpu", now)
        report["largest_before"] = summary("largest_before", "cpu", old)
    REPORT.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main(sys.argv[1])
