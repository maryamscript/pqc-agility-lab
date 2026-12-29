"""Scan one project the way the real program does and print JSON.

usage: python -I wide_worker.py <backend folder> <project folder> <runs> [auto]
Reading the files is timed too, because a user waits for it. With "auto" the
work is shared between the processor's cores, as the command line program does.
"""
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path


def main():
    backend, root, runs = sys.argv[1:4]
    shared = {"workers": None} if sys.argv[4:] == ["auto"] else {}
    sys.path.insert(0, str(Path(backend).resolve()))
    from app.scanner.paths import scan_path, source_files
    files = source_files(Path(root))
    lines = {"python": 0, "cpp": 0}
    count = {"python": 0, "cpp": 0}
    for path in files:
        kind = "python" if path.suffix.lower() == ".py" else "cpp"
        data = path.read_bytes()
        lines[kind] += data.count(b"\n") + (data[-1:] not in (b"", b"\n"))
        count[kind] += 1
    times, cpu = [], []
    for _ in range(int(runs)):
        started, used = time.perf_counter(), time.process_time()
        findings, skipped = scan_path(root, **shared)
        times.append(time.perf_counter() - started)
        cpu.append(time.process_time() - used)      # without waiting for other programs or the disk
    left_out = {s.file for s in skipped}
    checked = sum(path.read_bytes().count(b"\n") + (path.read_bytes()[-1:] not in (b"", b"\n"))
                  for path in files if path.relative_to(root).as_posix() not in left_out)
    print(json.dumps({
        "checked_files": len(files) - len(skipped), "checked_lines": checked,
        "files": len(files), "files_by_language": count,
        "lines": sum(lines.values()), "lines_by_language": lines,
        "skipped": [s._asdict() for s in skipped], "times": times, "cpu": cpu,
        "findings": [{k: v for k, v in asdict(f).items() if k != "quantum_vulnerable"} for f in findings]}))


if __name__ == "__main__":
    main()
