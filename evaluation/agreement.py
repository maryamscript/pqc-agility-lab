"""Compare the labels with the independent second pass; writes results/agreement.md.

labels/ holds the first labels and second_pass/ the second ones. Both were made
by an AI assistant, the second without seeing the first or any scanner result.
This shows whether the labelling rules give the same answer twice. It is not a
check by a person: that goes in `human_label`, see README.md.
"""
import csv
import json

from common import HERE, load_repos
from score import LABELS, USES, counts, judge


def read(path):
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def agreement(first, second):
    """Share of equal answers, and Cohen's kappa (0 = luck, 1 = always equal)."""
    n = len(first)
    same = sum(a == b for a, b in zip(first, second)) / n
    luck = sum(first.count(x) * second.count(x) for x in set(first) | set(second)) / n ** 2
    return same, 1.0 if luck == 1 else (same - luck) / (1 - luck)


def pair_up(first, second):
    """[(first row, second row)], refusing missing, extra, repeated or unknown entries."""
    by_id = {r["id"]: r for r in second}
    if len(by_id) != len(second) or set(by_id) != {r["id"] for r in first}:
        raise ValueError("the two passes do not cover the same rows")
    for r in second:
        if r["label"] not in LABELS:
            raise ValueError(f"{r['id']}: unknown label {r['label']!r}")
    return [(r, by_id[r["id"]]) for r in first]


def main():
    pairs, sets = {}, {}
    for repo in load_repos():
        name = repo["name"]
        sets.setdefault(repo["set"], []).append(name)
        pairs[name] = pair_up(read(HERE / "labels" / f"{name}.csv"), read(HERE / "second_pass" / f"{name}.csv"))
    every = [p for rows in pairs.values() for p in rows]
    first, second = [a["proposed_label"] for a, _ in every], [b["label"] for _, b in every]
    kind = lambda label: "use" if label in USES else label  # noqa: E731
    same, kappa = agreement(first, second)
    same_use, kappa_use = agreement([kind(x) for x in first], [kind(x) for x in second])
    lines = ["# Do two independent passes give the same labels?", "",
             "Both passes were made by an AI assistant. **No person has checked these labels.**",
             "The second pass did not see the first, but the same kind of assistant can repeat",
             "the same mistake, so agreement is weaker evidence than a check by a person.", "",
             "| Question | Same answer | Cohen's kappa |", "|---|---|---|",
             f"| Exact label | {sum(a == b for a, b in zip(first, second))} of {len(every)} ({same:.1%}) | {kappa:.2f} |",
             f"| Use or not a use | {round(same_use * len(every))} of {len(every)} ({same_use:.1%}) | {kappa_use:.2f} |",
             "", "## Would the scores change?", "",
             "Supported libraries only. Same scanner results, scored with each set of labels.", "",
             "| Projects | Scanner | Labels | Found | Missed | False alarms |", "|---|---|---|---|---|---|"]
    for which, names in sets.items():
        for scanner in ("regex", "new"):
            for title in ("first", "second"):
                judged = []
                for name in names:
                    path = HERE / "results" / scanner / f"{name}.json"
                    findings = json.loads(path.read_text(encoding="utf-8"))["findings"]
                    rows = [a if title == "first" else
                            {**a, "proposed_label": b["label"], "library": b["library"]} for a, b in pairs[name]]
                    judged += judge([{**r, "human_label": ""} for r in rows], findings, "supported")
                tp, fp, fn, _ = counts(judged)
                lines.append(f"| {which} | {scanner} | {title} | {tp} | {fn} | {fp} |")
    lines += ["", "## Rows where the passes differ", "", "A person should decide these first.", "",
              "| Row | Place | First | Second | Why the second pass said so |", "|---|---|---|---|---|"]
    for a, b in every:
        if a["proposed_label"] != b["label"]:
            reason = b["reason"].replace("|", "\\|")
            lines.append(f"| {a['id']} | `{a['file']}:{a['line']}` | {a['proposed_label']} | {b['label']} | {reason} |")
    text = "\n".join(lines) + "\n"
    (HERE / "results" / "agreement.md").write_text(text, encoding="utf-8", newline="\n")
    print(text)


if __name__ == "__main__":
    main()
