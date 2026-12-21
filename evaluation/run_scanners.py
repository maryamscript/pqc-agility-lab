"""Run one scanner over every pinned repository and save results/<name>/<repo>.json.

    python run_scanners.py regex
    python run_scanners.py old          (tag baseline-2026-12-21, extended C++ rules)
    python run_scanners.py old_basic    (same tag, the two-rule C++ scanner /scan used)
    python run_scanners.py new_first    (the new scanner before it was improved, commit d5c9209)
    python run_scanners.py new --backend ../backend --python ../backend/.venv/Scripts/python.exe
"""
import argparse
import io
import json
import re
import statistics
import subprocess
import sys
import tarfile
from pathlib import Path

from common import HERE, REPOS_DIR, load_repos

BASELINE_TAG = "baseline-2026-12-21"
CURVE_NAME = re.compile(r"NID_\w+|SECP\w+|sec[pt]\d+\w*|prime\d+\w*|SN_\w+|P-\d+|Brainpool\w+|(?:X|Ed)(?:25519|448)", re.I)


FIRST_VERSION = "d5c9209"


def saved_backend(revision):
    target = HERE / ".baseline" / revision
    if not (target / "backend").exists():
        data = subprocess.run(["git", "archive", revision, "backend"], cwd=HERE.parent,
                              check=True, capture_output=True).stdout
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            archive.extractall(target, filter="data")
    return target / "backend"


def has_known_parameter(finding):
    """A real number or curve name; a variable name such as `curve` is not known."""
    return finding["key_size"] is not None or bool(CURVE_NAME.fullmatch(finding["curve"] or ""))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("scanner", choices=["regex", "old", "old_basic", "new_first", "new"])
    parser.add_argument("--backend", help="backend folder (required for new)")
    parser.add_argument("--python", default=sys.executable, help="interpreter that has the backend's packages")
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()
    if args.scanner == "new" and not args.backend:
        parser.error("new needs --backend")
    backend = {"regex": "regex", "new": args.backend}.get(args.scanner) or str(
        saved_backend(FIRST_VERSION if args.scanner == "new_first" else BASELINE_TAG))
    engine = {"old": "extended", "old_basic": "basic"}.get(args.scanner, "default")
    out = HERE / "results" / args.scanner
    out.mkdir(parents=True, exist_ok=True)
    for repo in load_repos():
        done = subprocess.run([args.python, "-I", "-B", str(HERE / "scan_worker.py"), backend, engine,
                               str(REPOS_DIR / repo["name"]), str(args.runs)], capture_output=True, text=True)
        if done.returncode:
            raise SystemExit(done.stderr)
        result = json.loads(done.stdout)
        times, findings = result.pop("times"), result.pop("findings")
        report = {"scanner": args.scanner, "repo": repo["name"], "commit": repo["commit"], **result,
                  "seconds_median": round(statistics.median(times), 4), "runs": args.runs,
                  "finding_count": len(findings),
                  "known_parameter_count": sum(map(has_known_parameter, findings)), "findings": findings}
        (out / f"{repo['name']}.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
        print(f"{args.scanner:<9} {repo['name']:<10} files={report['files']} lines={report['lines']} "
              f"findings={len(findings)} known={report['known_parameter_count']} "
              f"skipped={len(report['skipped'])} seconds={report['seconds_median']}")


if __name__ == "__main__":
    main()
