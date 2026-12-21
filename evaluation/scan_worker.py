"""Scan one repository with one scanner and print JSON.

Runs as its own process so that two versions of `app` never mix.
usage: python -I scan_worker.py <scanner|backend folder> <engine> <repo> <runs>
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import read_source, source_files  # noqa: E402


def make_scan(backend, engine):
    if backend == "regex":
        import regex_baseline
        return regex_baseline.scan
    sys.path.insert(0, str(Path(backend).resolve()))
    from app.scanner.dispatch import scan_text
    extra = {} if engine == "default" else {"cpp_engine": engine}

    def scan(text, language):
        return [{"line": f.line, "primitive": f.primitive, "key_size": f.key_size, "curve": f.curve,
                 "usage": getattr(f, "usage", "key_generation"), "evidence": f.evidence}
                for f in scan_text(text, "file", language, **extra)]
    return scan


def main():
    backend, engine, root, runs = sys.argv[1:5]
    scan = make_scan(backend, engine)
    sources, skipped, findings, times = [], [], [], []
    for path, language in source_files(root):
        text = read_source(Path(root, path))
        if text is None:
            skipped.append({"file": path, "reason": "not UTF-8"})
        else:
            sources.append((path, language, text))
    for run in range(int(runs)):
        started = time.perf_counter()
        for path, language, text in sources:
            try:
                found = scan(text, language)
            except (SyntaxError, ValueError, RecursionError) as error:
                if run == 0:
                    skipped.append({"file": path, "reason": type(error).__name__})
                continue
            if run == 0:
                findings += [{"file": path, **f} for f in found]
        times.append(time.perf_counter() - started)
    print(json.dumps({"files": len(sources), "lines": sum(t.count("\n") + 1 for *_, t in sources),
                      "skipped": skipped, "times": times, "findings": findings}))


if __name__ == "__main__":
    main()
