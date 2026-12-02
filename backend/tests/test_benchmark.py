from app.benchmark.runner import benchmark_accuracy, benchmark_throughput


def test_python_and_extended_cpp_are_exact_on_the_corpus():
    scanners = benchmark_accuracy()["by_scanner"]
    for label in ("python", "cpp_extended"):
        assert scanners[label]["fp"] == 0 and scanners[label]["fn"] == 0, label


def test_extended_cpp_finds_more_than_the_basic_analyzer():
    scanners = benchmark_accuracy()["by_scanner"]
    assert scanners["cpp_extended"]["recall"] > scanners["cpp_basic"]["recall"]
    assert scanners["cpp_basic"]["fp"] == 0   # basic is precise, just narrow


def test_known_limitations_are_actually_limitations():
    # If one of these starts passing, the limitation list is out of date.
    limits = benchmark_accuracy()["known_limitations"]
    assert limits and not any(item["handled_correctly"] for item in limits)


def test_throughput_returns_a_row_per_scanner_and_size():
    rows = benchmark_throughput(sizes=(5, 10), repeats=1)
    assert len(rows) == 6
    assert all(row["median_ms"] >= 0 for row in rows)
