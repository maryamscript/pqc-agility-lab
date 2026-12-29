import csv
import json

import pytest

import agreement
import regex_baseline
import scan_wide
import score
import score_wide
from common import HERE, load_repos, source_files, statement_spans
from run_scanners import has_known_parameter
from sample import candidates_in, draw


def row(line, end, label, human="", library="openssl", reviewer=""):
    return {"id": f"r{line}", "file": "a.c", "line": str(line), "end_line": str(end), "proposed_label": label,
            "human_label": human, "library": library, "reviewer": reviewer}


def hit(line, usage="key_generation", file="a.c"):
    return {"file": file, "line": line, "usage": usage}


def test_finding_anywhere_in_a_multi_line_statement_matches():
    for line, flagged in ((4, False), (5, True), (7, True), (8, False)):
        assert score.judge([row(5, 7, "signing")], [hit(line)], "all") == [(True, flagged)]


def test_finding_in_another_file_does_not_match():
    assert score.judge([row(5, 5, "signing")], [hit(5, file="b.c")], "all") == [(True, False)]


def test_human_label_beats_the_proposal_and_unsure_is_dropped():
    rows = [row(1, 1, "signing", human="not_use"), row(2, 2, "unsure"), row(3, 3, "signing", human="unsure")]
    assert score.judge(rows, [], "all") == [(False, False)]


def test_unknown_label_is_an_error():
    with pytest.raises(ValueError):
        score.judge([row(1, 1, "sign")], [], "all")


def test_keygen_scope_ignores_other_findings_and_counts_other_uses_as_negative():
    rows = [row(1, 1, "key_generation"), row(2, 2, "signing"), row(3, 3, "signing")]
    findings = [hit(1), hit(2), hit(3, "signing")]
    assert score.judge(rows, findings, "keygen") == [(True, True), (False, True), (False, False)]


def test_supported_scope_drops_other_libraries_but_keeps_negatives_and_hardcoded_keys():
    rows = [row(1, 1, "signing", library="other"), row(2, 2, "not_use", library="none"),
            row(3, 3, "hardcoded_key", library="other"), row(4, 4, "signing")]
    assert score.judge(rows, [], "supported") == [(False, False), (True, False), (True, False)]


def test_metrics_by_hand():
    m = score.metrics([(True, True)] * 3 + [(False, True)] + [(True, False)] * 2 + [(False, False)] * 4)
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (3, 1, 2, 4)
    assert (m["precision"], m["recall"], m["f1"]) == (0.75, 0.6, 0.667)


def test_nothing_flagged_has_no_precision():
    m = score.metrics([(True, False), (False, False)])
    assert m["precision"] is None and m["precision_ci95"] is None and m["recall"] == 0


def test_wilson_matches_published_example():
    assert score.wilson(5, 10) == [0.237, 0.763]


def test_status_needs_label_and_reviewer_on_every_row():
    done = row(1, 1, "signing", human="signing", reviewer="A")
    assert score.status([done]).startswith("human-checked")
    assert score.status([done, row(2, 2, "signing", human="signing")]).startswith("PROVISIONAL")


def test_sample_is_repeatable_and_order_independent():
    pool = [{"file": "f", "line": n, "end_line": n} for n in range(100)]
    assert draw(pool, 10, "s") == draw(pool[::-1], 10, "s") != draw(pool, 10, "t")
    assert len(draw(pool, 500, "s")) == 100


def test_c_statement_spans():
    text = "int f() {\n  /* RSA_sign(; */\n  x = RSA_sign(a,\n    \";\");\n  for(i = 0; i < 2; i++) g();\n}\n"
    span = statement_spans(text, "cpp")
    assert span(3) == span(4) == (3, 4)
    assert span(2) == (2, 2)
    assert span(5) == (5, 5)


def test_python_statement_spans():
    text = 'def f(a,\n      b):\n    """doc\n    more"""\n    k = g(\n        1)\n'
    span = statement_spans(text, "python")
    assert span(1) == (1, 2)
    assert span(4) == (4, 4)
    assert span(5) == span(6) == (5, 6)


def test_one_candidate_per_statement():
    assert candidates_in("sig = key.sign(\n    data,\n    ec.ECDSA(h()))\n", "python") == [(1, 3, 1)]


def test_regex_baseline_is_naive_on_purpose():
    found = regex_baseline.scan("# RSA.generate(2048)\nk = RSA.generate(4096)\n", "python")
    assert [(f["line"], f["key_size"]) for f in found] == [(1, 2048), (2, 4096)]


def test_variable_name_is_not_a_known_curve():
    assert not has_known_parameter({"key_size": None, "curve": "curve"})
    assert has_known_parameter({"key_size": None, "curve": "NID_secp384r1"})
    assert has_known_parameter({"key_size": 2048, "curve": None})


def test_source_files_skip_git_and_sort(tmp_path):
    for name in ("b.py", "a.c", ".git/x.py", "notes.txt"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text("")
    assert source_files(tmp_path) == [("a.c", "cpp"), ("b.py", "python")]


def test_committed_label_files_are_valid():
    for repo in load_repos():
        assert len(repo["commit"]) == 40
        with (HERE / "labels" / f"{repo['name']}.csv").open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        assert rows and all(score.final_label(r) in score.LABELS and r["reason"] for r in rows)


def test_agreement_between_two_labelling_passes():
    assert agreement.agreement(["a", "b", "a", "b"], ["a", "b", "a", "b"]) == (1, 1)
    assert agreement.agreement(["a", "a", "b", "b"], ["a", "b", "a", "b"]) == (0.5, 0)  # no better than luck
    first = [row(1, 1, "signing"), row(2, 2, "not_use")]
    second = [{"id": "r2", "label": "not_use"}, {"id": "r1", "label": "unsure"}]
    assert [b["label"] for _, b in agreement.pair_up(first, second)] == ["unsure", "not_use"]
    for bad in (second[:1], second + second[:1], [second[0], {"id": "r1", "label": "sign"}]):
        with pytest.raises(ValueError):
            agreement.pair_up(first, bad)


# ------------------------------------------------------------ the 50-project study

def test_no_project_is_used_for_both_improving_and_testing():
    repos = scan_wide.all_repos()
    names = [r["name"] for r in repos]
    assert len(names) == len(set(names)) == 50
    assert {r["set"] for r in repos} == {"improve", "test"}
    assert all(len(r["commit"]) == 40 for r in repos)


def test_wide_labels_belong_to_the_test_projects_only():
    test = {r["name"] for r in scan_wide.all_repos() if r["set"] == "test"}
    files = {p.stem: p for p in (HERE / "labels_wide").glob("*.csv")}
    assert set(files) == test
    rows = [row for p in files.values() for row in csv.DictReader(p.open(encoding="utf-8", newline=""))]
    assert len(rows) == len({r["id"] for r in rows}) == 338
    assert all(score.final_label(r) in score.LABELS for r in rows)


def test_published_scores_follow_from_the_saved_results():
    labels, scans = score_wide.load()
    published = json.loads((HERE / "results_wide" / "scores.json").read_text(encoding="utf-8"))["scores"]
    for scope in score_wide.SCOPES:
        for version in score_wide.VERSIONS:
            pairs = [p for repo, rows in labels.items()
                     for p in score.judge(rows, scans[version, repo]["findings"], scope)]
            m = published[scope][version]["ALL"]
            assert score.counts(pairs) == (m["tp"], m["fp"], m["fn"], m["tn"])


def test_the_project_list_names_every_project():
    text = (HERE / "REPOS.md").read_text(encoding="utf-8")
    summary = json.loads((HERE / "results_wide" / "summary.json").read_text(encoding="utf-8"))
    assert all(f"| [{r['name']}](" in text and r["commit"] in text for r in scan_wide.all_repos())
    assert f"{summary['lines']:,} lines of code" in text
