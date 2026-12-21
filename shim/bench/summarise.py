"""Combine several benchmark runs into results/summary.md.

    for each run:  docker compose run --rm bench, then rename benchmark.json to runN.json
    python shim/bench/summarise.py

One run is not enough: the same laptop can be 50% slower a moment later.  The
table shows the middle run, with the fastest and slowest run in brackets.
"""
import json
from pathlib import Path
from statistics import median

RESULTS = Path(__file__).parent / "results"
OPERATIONS = ("keygen", "encapsulate", "decapsulate")


def main():
    runs = [json.loads(p.read_text()) for p in sorted(RESULTS.glob("run*.json"))]
    if not runs or any(r["quick_run"] for r in runs):
        raise SystemExit("needs full runs (not --quick) saved as results/run*.json")
    env = runs[0]["environment"]
    lines = ["# Cryptography benchmark", "",
             f"{len(runs)} runs in Docker on {env['cpu']}, {env['openssl']}.",
             "Middle run, with the fastest and slowest run in brackets. Milliseconds.", "",
             "| Algorithm | Key generation | Encapsulate | Decapsulate | Encapsulate + decapsulate |",
             "|---|---|---|---|---|"]

    def cell(values):
        return f"{median(values):.3g} ({min(values):.3g} to {max(values):.3g})"

    for name in runs[0]["algorithms"]:
        ops = [r["algorithms"][name]["operations"] for r in runs]
        cells = [cell([o[k]["median_ms"] for o in ops]) for k in OPERATIONS]
        cells.append(cell([o["encapsulate"]["median_ms"] + o["decapsulate"]["median_ms"] for o in ops]))
        lines.append(f"| {name} | " + " | ".join(cells) + " |")

    lines += ["", "| Algorithm | Public key | Ciphertext | Sent in total | Working memory | Reference ticks, encapsulate + decapsulate |",
              "|---|---|---|---|---|---|"]
    for name, a in runs[0]["algorithms"].items():
        ticks = median(sum(r["algorithms"][name]["operations"][k]["median_cycles"]
                           for k in OPERATIONS[1:]) for r in runs)
        memory = median(r["algorithms"][name]["working_memory_kb"] for r in runs)
        lines.append(f"| {name} | {a['public_key_bytes']} B | {a['ciphertext_bytes']} B | "
                     f"{a['exchange_total_bytes']} B | {memory:.1f} KB | {ticks:,.0f} |")
    lines += ["", f"Ticks: {runs[0]['cycles']['note']}.", "", f"Memory: {runs[0]['memory']['note']}."]
    text = "\n".join(lines) + "\n"
    (RESULTS / "summary.md").write_text(text, encoding="utf-8", newline="\n")
    print(text)


if __name__ == "__main__":
    main()
