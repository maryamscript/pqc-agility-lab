"""Score scanners against the labelled sample; writes results/scores.json and .md.

A finding matches a row when it is in the same file and its line lies between
the row's `line` and `end_line`, i.e. anywhere in the same statement.
Findings outside the sample are not judged. A person's `human_label` always
beats `proposed_label`; `unsure` rows are left out.
"""
import csv
import json
import math
import random
from pathlib import Path

from common import HERE, load_repos

SUPPORTED = {"openssl", "cryptography", "pycryptodome"}
USES = {"key_generation", "key_loading", "signing", "key_exchange", "encryption", "hardcoded_key"}
LABELS = USES | {"not_use", "unsure"}
SCANNERS = ["regex", "old", "old_basic", "new_first", "new"]
SCOPES = {
    "all": "every kind of use, any library",
    "supported": "every kind of use, only OpenSSL, cryptography and PyCryptodome (plus hardcoded keys)",
    "keygen": "key generation only, any library",
}


def final_label(row):
    label = (row["human_label"] or row["proposed_label"]).strip()
    if label not in LABELS:
        raise ValueError(f"{row['id']}: unknown label {label!r}")
    return label


def judge(rows, findings, scope):
    """One (is really a use, was flagged) pair per scored row."""
    by_file = {}
    for finding in findings:
        if scope != "keygen" or finding["usage"] == "key_generation":
            by_file.setdefault(finding["file"], []).append(finding["line"])
    pairs = []
    for row in rows:
        label = final_label(row)
        if label == "unsure":
            continue
        if (scope == "supported" and label in USES - {"hardcoded_key"}
                and row["library"] not in SUPPORTED):
            continue
        truth = label == "key_generation" if scope == "keygen" else label in USES
        first, last = int(row["line"]), int(row["end_line"])
        pairs.append((truth, any(first <= n <= last for n in by_file.get(row["file"], []))))
    return pairs


def wilson(hits, total, z=1.96):
    """95% interval for a proportion; None when there is nothing to divide by."""
    if not total:
        return None
    p, d = hits / total, 1 + z * z / total
    centre = (p + z * z / (2 * total)) / d
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / d
    return [round(max(0.0, centre - half), 3), round(min(1.0, centre + half), 3)]


def f1_of(tp, fp, fn):
    return 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None


def bootstrap_f1(pairs, seed=1, rounds=2000):
    tp, fp, fn, _ = counts(pairs)
    if tp == 0 or fp + fn == 0:
        return None  # resampling cannot vary a 0 or a 1, so an interval would mislead
    rng, values = random.Random(seed), []
    for _ in range(rounds):
        value = f1_of(*counts(rng.choices(pairs, k=len(pairs)))[:3])
        if value is not None:
            values.append(value)
    values.sort()
    return [round(values[int(len(values) * 0.025)], 3), round(values[int(len(values) * 0.975)], 3)]


def counts(pairs):
    return (sum(t and f for t, f in pairs), sum(f and not t for t, f in pairs),
            sum(t and not f for t, f in pairs), sum(not t and not f for t, f in pairs))


def metrics(pairs):
    tp, fp, fn, tn = counts(pairs)
    share = lambda hits, total: round(hits / total, 3) if total else None  # noqa: E731
    f1 = f1_of(tp, fp, fn)
    return {"rows": len(pairs), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": share(tp, tp + fp), "precision_ci95": wilson(tp, tp + fp),
            "recall": share(tp, tp + fn), "recall_ci95": wilson(tp, tp + fn),
            "f1": None if f1 is None else round(f1, 3), "f1_ci95": bootstrap_f1(pairs)}


def status(rows):
    checked = sum(bool(r["human_label"].strip()) and bool(r["reviewer"].strip()) for r in rows)
    if checked == len(rows):
        return f"human-checked: all {len(rows)} rows"
    return f"PROVISIONAL, AI-proposed labels: {checked} of {len(rows)} rows checked by a person"


def show(value, interval):
    if value is None:
        return "n/a"
    return f"{value:.2f}" + (f" ({interval[0]:.2f}-{interval[1]:.2f})" if interval else "")


def main():
    labels, scans, sets = {}, {}, {}
    for repo in load_repos():
        name = repo["name"]
        sets.setdefault(repo["set"], []).append(name)
        with (HERE / "labels" / f"{name}.csv").open(encoding="utf-8", newline="") as handle:
            labels[name] = list(csv.DictReader(handle))
        for scanner in SCANNERS:
            path = HERE / "results" / scanner / f"{name}.json"
            if path.exists():
                scan = json.loads(path.read_text(encoding="utf-8"))
                if scan["commit"] != repo["commit"]:
                    raise SystemExit(f"{path}: scanned a different commit")
                scans[(scanner, name)] = scan
    present = [s for s in SCANNERS if all((s, n) in scans for n in labels)]
    every = [r for rows in labels.values() for r in rows]
    report = {"label_status": status(every), "unsure_rows": sum(final_label(r) == "unsure" for r in every), "scores": {}}
    lines = ["# Results", "", f"Label status: **{report['label_status']}**. "
             f"{report['unsure_rows']} unsure rows are left out.", "",
             "Brackets are 95% intervals. TP, FP and FN count sampled statements.", "",
             "## Scan summary", "",
             "| Scanner | Repo | Files | Lines | Findings | Known size or curve | Skipped | Median seconds |",
             "|---|---|---|---|---|---|---|---|"]
    for scanner in present:
        for name in labels:
            s = scans[(scanner, name)]
            lines.append(f"| {scanner} | {name} | {s['files']} | {s['lines']} | {s['finding_count']} | "
                         f"{s['known_parameter_count']} | {len(s['skipped'])} | {s['seconds_median']} |")
    for scope, meaning in SCOPES.items():
        lines += ["", f"## Accuracy: {scope}", "", f"Counts {meaning}.", "",
                  "| Scanner | Repo | TP | FP | FN | Precision | Recall | F1 |", "|---|---|---|---|---|---|---|---|"]
        for scanner in present:
            judged = {n: judge(labels[n], scans[(scanner, n)]["findings"], scope) for n in labels}
            # Never pooled together: the scanner was improved on the first set.
            groups = {f"ALL {which}": [p for n in names for p in judged[n]] for which, names in sets.items()}
            for name, pairs in {**judged, **groups}.items():
                m = metrics(pairs)
                report["scores"].setdefault(scope, {}).setdefault(scanner, {})[name] = m
                lines.append(f"| {scanner} | {name} | {m['tp']} | {m['fp']} | {m['fn']} | "
                             f"{show(m['precision'], m['precision_ci95'])} | {show(m['recall'], m['recall_ci95'])} | "
                             f"{show(m['f1'], m['f1_ci95'])} |")
    out = HERE / "results"
    (out / "scores.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")
    (out / "scores.md").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
