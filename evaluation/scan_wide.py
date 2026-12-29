"""Run the scanner over the 50 projects, several at a time.

    python scan_wide.py after --backend ../backend
    python scan_wide.py before                      (the version of commit 18ef486)
    python scan_wide.py regex                       (the plain text search)
    python scan_wide.py after --backend ../backend --only improve

Saves results_wide/<version>/<project>.json. Run with the backend's Python.
"""
import argparse
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from common import HERE, REPOS_DIR, load_repos
from run_scanners import saved_backend

BEFORE = "18ef486"
SIX = {"development": "improve", "holdout": "improve"}     # their misses were read earlier


def all_repos():
    old = [{**r, "set": SIX[r["set"]]} for r in load_repos()]
    return old + load_repos("repos_wide.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("version", choices=["before", "after", "regex"])
    parser.add_argument("--backend")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--only", choices=["improve", "test"])
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=6)
    args = parser.parse_args()
    if args.version == "after" and not args.backend:
        parser.error("after needs --backend")
    backend = args.backend or ("" if args.version == "regex" else str(saved_backend(BEFORE)))
    out = HERE / "results_wide" / args.version
    out.mkdir(parents=True, exist_ok=True)

    def one(repo):
        root = str(REPOS_DIR / repo["name"])
        worker = (["scan_worker.py", "regex", "default", root] if args.version == "regex"
                  else ["wide_worker.py", backend, root])
        done = subprocess.run([args.python, "-I", "-B", str(HERE / worker[0]), *worker[1:], str(args.runs)],
                              capture_output=True, text=True)
        if done.returncode:
            raise SystemExit(f"{repo['name']}: {done.stderr[-2000:]}")
        report = {"version": args.version, "repo": repo["name"], "commit": repo["commit"], **json.loads(done.stdout)}
        (out / f"{repo['name']}.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
        return repo, report

    repos = [r for r in all_repos() if args.only in (None, r["set"])]
    total = {"files": 0, "lines": 0, "findings": 0, "skipped": 0, "seconds": 0.0}
    with ThreadPoolExecutor(args.jobs) as pool:
        for repo, r in pool.map(one, repos):
            row = {"files": r["files"], "lines": r["lines"], "findings": len(r["findings"]),
                   "skipped": len(r["skipped"]), "seconds": round(min(r["times"]), 2)}
            for key in total:
                total[key] += row[key]
            print(f"{repo['set']:<8} {repo['name']:<17} " + " ".join(f"{k}={v}" for k, v in row.items()), flush=True)
    print("TOTAL", {k: round(v, 1) for k, v in total.items()})


if __name__ == "__main__":
    main()
