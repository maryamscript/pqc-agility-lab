"""Score the 18 unseen projects; writes results_wide/scores.md and scores.json.

    python score_wide.py

Compares the scanner before and after the December 2026 improvements with the
plain text search, on the 338 labelled statements in labels_wide/. The rules
for a match are those of score.py.
"""
import csv
import json

from common import HERE
from scan_wide import all_repos
from score import SUPPORTED, final_label, judge, metrics, show, status

VERSIONS = {"regex": "Plain text search", "before": "Scanner before (18ef486)", "after": "Scanner now"}
SCOPES = {"all": "Every kind of use, any library",
          "supported": "Only OpenSSL, cryptography and PyCryptodome, plus pasted keys"}


def load():
    labels, scans = {}, {}
    for repo in (r for r in all_repos() if r["set"] == "test"):
        name = repo["name"]
        with (HERE / "labels_wide" / f"{name}.csv").open(encoding="utf-8", newline="") as handle:
            labels[name] = list(csv.DictReader(handle))
        for version in VERSIONS:
            scan = json.loads((HERE / "results_wide" / version / f"{name}.json").read_text(encoding="utf-8"))
            if scan["commit"] != repo["commit"]:
                raise SystemExit(f"{version}/{name}: scanned a different commit")
            scans[version, name] = scan
    return labels, scans


def main():
    labels, scans = load()
    every = [row for rows in labels.values() for row in rows]
    report = {"label_status": status(every), "projects": len(labels), "rows": len(every),
              "unsure_rows": sum(final_label(r) == "unsure" for r in every), "scores": {}}
    lines = ["# Results on 18 unseen projects", "",
             f"Label status: **{report['label_status']}**. {report['unsure_rows']} unsure rows are left out.", "",
             "Brackets are 95% intervals. The rows of one project are not independent, so the",
             "real uncertainty is somewhat larger."]
    for scope, title in SCOPES.items():
        lines += ["", f"## {title}", "", "| Tool | Found | Missed | False alarms | Precision | Recall | F1 |",
                  "|---|---|---|---|---|---|---|"]
        for version, name in VERSIONS.items():
            pairs = [p for repo, rows in labels.items() for p in judge(rows, scans[version, repo]["findings"], scope)]
            m = report["scores"].setdefault(scope, {}).setdefault(version, {})["ALL"] = metrics(pairs)
            lines.append(f"| {name} | {m['tp']} | {m['fn']} | {m['fp']} | {show(m['precision'], m['precision_ci95'])} | "
                         f"{show(m['recall'], m['recall_ci95'])} | {show(m['f1'], m['f1_ci95'])} |")
    lines += ["", "## By project (any library)", "",
              "Found / missed / false alarms.", "",
              "| Project | Real uses | Plain text search | Before | Now |", "|---|---|---|---|---|"]
    for repo, rows in labels.items():
        cells = []
        for version in VERSIONS:
            m = report["scores"]["all"][version][repo] = metrics(judge(rows, scans[version, repo]["findings"], "all"))
            cells.append(f"{m['tp']} / {m['fn']} / {m['fp']}")
        lines.append(f"| {repo} | {m['tp'] + m['fn']} | " + " | ".join(cells) + " |")
    lines += ["", "## By library (scanner now)", "", "| Library | Real uses | Found |", "|---|---|---|"]
    found = {}
    for repo, rows in labels.items():
        for row in rows:
            pairs = judge([row], scans["after", repo]["findings"], "all")
            if pairs and pairs[0][0]:
                hit = found.setdefault(row["library"], [0, 0])
                hit[0] += 1
                hit[1] += pairs[0][1]
    lines += [f"| {library}{'' if library in SUPPORTED else ' (new)'} | {total} | {hits} |"
              for library, (total, hits) in sorted(found.items(), key=lambda x: (-x[1][0], x[0]))]
    out = HERE / "results_wide"
    (out / "scores.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    (out / "scores.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
