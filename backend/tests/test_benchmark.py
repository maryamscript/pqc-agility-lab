from app.benchmark.runner import benchmark_accuracy, benchmark_throughput


def test_syntax_tree_scanners_are_exact_on_the_corpus():
    scanners = benchmark_accuracy()["by_scanner"]
    for label in ("python", "cpp_ast"):
        assert scanners[label]["fp"] == 0 and scanners[label]["fn"] == 0, label


def test_extended_cpp_finds_more_than_the_basic_analyzer():
    scanners = benchmark_accuracy()["by_scanner"]
    assert scanners["cpp_extended"]["recall"] > scanners["cpp_basic"]["recall"]


def test_syntax_tree_beats_both_regex_versions():
    scanners = benchmark_accuracy()["by_scanner"]
    for label in ("cpp_extended", "cpp_basic"):
        assert scanners["cpp_ast"]["f1"] > scanners[label]["f1"]


def test_known_limitations_are_actually_limitations():
    # If one of these starts passing, the limitation list is out of date.
    limits = benchmark_accuracy()["known_limitations"]
    assert limits and not any(item["handled_correctly"] for item in limits)


def test_throughput_returns_a_row_per_scanner_and_size():
    rows = benchmark_throughput(sizes=(5, 10), repeats=1)
    assert len(rows) == 8
    assert all(row["median_ms"] >= 0 for row in rows)
