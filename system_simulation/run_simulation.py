#!/usr/bin/env python3
"""
PQC-Agility-Lab: end-to-end system simulation.

Question answered: "does the system we built actually work?"

The simulation takes a fictional company codebase (sample_project/) whose
cryptography is KNOWN in advance, runs it through every part of the system,
and checks each result against that ground truth:

    1. Discovery      scanners find the planted keys, ignore the decoys
    2. Risk and CBOM  scores, summaries and the policy are consistent
    3. CLI vs API     the command line and the API agree
    4. Policy -> shim the C++ shim obeys the generated policy
    5. Migration      the migration plan is right, and rescanning after
                      each simulated fix matches the plan's prediction
    6. Robustness     bad, huge and hostile input never crashes the server
    7. Benchmark      the built-in accuracy benchmark still agrees
    8. Frontend       (optional) the web UI still builds

Usage (from anywhere):

    python system_simulation/run_simulation.py              # in-process, no server needed
    python system_simulation/run_simulation.py --live http://127.0.0.1:8000
    python system_simulation/run_simulation.py --help

Exit code: 0 when every FUNCTIONAL check passes, 1 otherwise
(2 with --strict when robustness checks fail too).
"""

import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
BACKEND = REPO / "backend"
SHIM = REPO / "shim"
FRONTEND = REPO / "frontend"
SAMPLE = HERE / "sample_project"
OUTPUT = HERE / "output"

LANG_BY_SUFFIX = {".py": "python", ".cpp": "cpp", ".cc": "cpp", ".h": "cpp", ".hpp": "cpp"}

# ============================================================================
# Results
# ============================================================================


@dataclass
class Check:
    stage: str
    name: str
    status: str            # PASS FAIL SKIP NOTE
    kind: str              # functional | robustness | observation
    detail: str = ""
    known_issue: str = ""


@dataclass
class Results:
    checks: list = field(default_factory=list)
    metrics: dict = field(default_factory=dict)
    quiet: bool = False
    current_stage: str = ""

    def stage(self, title: str):
        self.current_stage = title
        if not self.quiet:
            print(f"\n== {title} ==")

    def add(self, name, status, kind="functional", detail="", known_issue=""):
        check = Check(self.current_stage, name, status, kind, detail, known_issue)
        self.checks.append(check)
        if not self.quiet:
            line = f"  [{status}] {name}"
            if detail:
                line += f" - {detail}"
            print(line)
        return check

    def expect(self, name, condition, ok="", bad="", kind="functional", known_issue=""):
        return self.add(name, "PASS" if condition else "FAIL", kind,
                        ok if condition else bad, known_issue if not condition else "")

    # counts -----------------------------------------------------------
    def count(self, status, kind=None):
        return sum(1 for c in self.checks
                   if c.status == status and (kind is None or c.kind == kind))

    @property
    def functional_failures(self):
        return [c for c in self.checks if c.status == "FAIL" and c.kind == "functional"]

    @property
    def robustness_failures(self):
        return [c for c in self.checks if c.status == "FAIL" and c.kind == "robustness"]


# ============================================================================
# API access: in-process (default) or a running server (--live)
# ============================================================================


class InProcessApi:
    """Calls the real FastAPI app directly; no server needs to be running."""

    label = "in-process"

    def __init__(self):
        if str(BACKEND) not in sys.path:
            sys.path.insert(0, str(BACKEND))
        with warnings.catch_warnings():          # hide library deprecation noise only here
            warnings.simplefilter("ignore")
            from fastapi.testclient import TestClient
            from app.main import app

            self.client = TestClient(app, raise_server_exceptions=False)

    def request(self, method, path, body=None, raw=None):
        start = time.perf_counter()
        if raw is not None:
            response = self.client.request(
                method, path, content=raw, headers={"Content-Type": "application/json"})
        else:
            response = self.client.request(method, path, json=body)
        elapsed = time.perf_counter() - start
        try:
            data = response.json()
        except ValueError:
            data = response.text
        return response.status_code, data, elapsed


class LiveApi:
    """Calls a running server over HTTP (stdlib only)."""

    def __init__(self, base_url):
        self.base = base_url.rstrip("/")
        self.label = f"live {self.base}"

    def request(self, method, path, body=None, raw=None):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"Content-Type": "application/json"})
        start = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=120) as response:
                status, text = response.status, response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as error:
            status, text = error.code, error.read().decode("utf-8", "replace")
        elapsed = time.perf_counter() - start
        try:
            return status, json.loads(text), elapsed
        except ValueError:
            return status, text, elapsed


# ============================================================================
# Ground truth (read from marker comments in the sample project)
# ============================================================================

MARKER = re.compile(r"(?:#|//)\s*@(plant-ext|plant|blind)\b\s*(.*)$")


def load_ground_truth(root: Path):
    """
    Markers sit on the line ABOVE the statement they describe:

        # @plant RSA 2048           expected by every scanner
        # @plant-ext ECC X25519     the original two-rule C++ scanner missed it
        # @blind direct-import      documented blind spot (reported, not scored)
    """
    plants, blinds, files = [], [], []
    for path in sorted(root.rglob("*")):
        if path.suffix not in LANG_BY_SUFFIX:
            continue
        rel = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        files.append((rel, LANG_BY_SUFFIX[path.suffix], text))
        for index, line in enumerate(text.splitlines()):
            match = MARKER.search(line)
            if not match:
                continue
            kind, rest = match.groups()
            target = index + 2                      # next line, 1-based
            if kind == "blind":
                blinds.append({"file": rel, "line": target, "label": rest.strip()})
            else:
                primitive, attribute = rest.split()[:2]
                plants.append({
                    "file": rel, "line": target, "primitive": primitive,
                    "key_size": int(attribute) if primitive == "RSA" else None,
                    "curve": attribute if primitive == "ECC" else None,
                    "ext": kind == "plant-ext",
                })
    return files, plants, blinds


def scan_all(api, endpoint, files):
    """POST every file to an endpoint. Returns {file: (status, data)}."""
    out = {}
    for rel, language, text in files:
        status, data, _ = api.request(
            "POST", endpoint,
            {"source_code": text, "language": language, "filename": rel})
        out[rel] = (status, data)
    return out


def components_of(scan_output):
    found = []
    for rel, (status, data) in scan_output.items():
        if status == 200 and isinstance(data, dict):
            for component in data["cbom"]["components"]:
                found.append((rel, component))
    return found


def compare(scan_output, plants, blinds, include_ext):
    """Score findings against the planted ground truth."""
    expected = [p for p in plants if include_ext or not p["ext"]]
    blind_lines = {(b["file"], b["line"]) for b in blinds}
    found = components_of(scan_output)

    matched, missed, wrong = [], [], []
    used = set()
    for plant in expected:
        hits = [(i, c) for i, (rel, c) in enumerate(found)
                if rel == plant["file"] and c["line"] == plant["line"]]
        if not hits:
            missed.append(plant)
            continue
        index, component = hits[0]
        used.add(index)
        same = (component["primitive"] == plant["primitive"]
                and component["key_size"] == plant["key_size"]
                and component["curve"] == plant["curve"])
        (matched if same else wrong).append((plant, component))

    extras = [(rel, c) for i, (rel, c) in enumerate(found)
              if i not in used and (rel, c["line"]) not in blind_lines
              and not any(p["file"] == rel and p["line"] == c["line"] for p in plants)]

    tp = len(matched)
    fp = len(extras) + len(wrong)
    fn = len(missed) + len(wrong)
    return {
        "expected": len(expected), "tp": tp, "fp": fp, "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else 1.0,
        "recall": tp / (tp + fn) if tp + fn else 1.0,
        "missed": missed, "wrong": wrong, "extras": extras,
    }


def describe(plant):
    attribute = plant["key_size"] if plant["primitive"] == "RSA" else plant["curve"]
    return f"{plant['file']}:{plant['line']} {plant['primitive']} {attribute}"


# ============================================================================
# Shim helpers
# ============================================================================


def find_or_build_shim(workdir: Path):
    """Return (path_to_demo_binary, note). Binary is None if it cannot be built."""
    for candidate in (SHIM / "build" / "pqc_shim_demo", SHIM / "build" / "pqc_shim_demo.exe",
                      SHIM / "build" / "Debug" / "pqc_shim_demo.exe",
                      SHIM / "build" / "Release" / "pqc_shim_demo.exe"):
        # An older build would test code that is no longer there.
        sources = [*(SHIM / "src").glob("*"), *(SHIM / "include").glob("*")]
        if candidate.exists() and candidate.stat().st_mtime >= max(
                s.stat().st_mtime for s in sources):
            return candidate, f"using existing build {candidate.relative_to(REPO)}"

    compiler = next((shutil.which(c) for c in ("c++", "g++", "clang++") if shutil.which(c)), None)
    if not compiler:
        return None, "no C++ compiler found (c++, g++, clang++); build the shim with CMake instead"

    binary = workdir / "pqc_shim_demo"
    command = [compiler, "-std=c++17", "-I", str(SHIM / "include"),
               *(str(SHIM / "src" / name) for name in ("pqc_shim.cpp", "pq_kem.cpp", "demo_main.cpp")),
               "-o", str(binary), "-lcrypto", "-pthread"]
    result = subprocess.run(command, capture_output=True, text=True)
    if re.search(r"openssl/\w+\.h: No such file", result.stderr):
        return None, "OpenSSL 3.5 headers not installed; run 'docker compose run --rm tests'"
    if result.returncode != 0:
        return None, "COMPILE FAILED: " + result.stderr.strip().splitlines()[-1][:200]
    return binary, f"compiled with {Path(compiler).name}"


def run_demo(binary, policy_text, workdir, name):
    policy_path = workdir / f"{name}.yaml"
    policy_path.write_text(policy_text, encoding="utf-8")
    result = subprocess.run([str(binary), str(policy_path)], capture_output=True, text=True)
    return result.returncode, result.stdout, result.stderr


# ============================================================================
# Migration helpers (simulate a developer fixing each finding)
# ============================================================================

PY_CALL = re.compile(
    r"(RSA\.generate\([^)]*\)|\bgenerate\([^)]*\)|rsa\.generate_private_key\([^)]*\)"
    r"|ec\.generate_private_key\(ec\.\w+\(\)\))")


def migrate_file_text(text, language, line_numbers):
    """
    Replace the statements starting at the given 1-based lines.
    The number of lines never changes, so other findings keep their line numbers.
    """
    lines = text.splitlines()
    for number in line_numbers:
        index = number - 1
        if language == "python":
            match = PY_CALL.search(lines[index])
            if not match:
                raise ValueError(f"cannot rewrite line {number}: {lines[index]!r}")
            lines[index] = (lines[index][:match.start()]
                            + "pqc_hybrid_kem.generate_keypair()" + lines[index][match.end():])
        else:
            end = index
            while ";" not in lines[end]:
                end += 1
            lines[index] = "    // migrated: ML-KEM-768 hybrid"
            for blank in range(index + 1, end + 1):
                lines[blank] = ""
    return "\n".join(lines) + "\n"


# ============================================================================
# Stages
# ============================================================================


def stage_environment(r: Results, api, options):
    r.stage("Stage 0: Environment")
    r.expect("Python 3.10 or newer", sys.version_info >= (3, 10),
             ok=sys.version.split()[0], bad=sys.version.split()[0])
    r.add("API access mode", "NOTE", "observation", api.label)
    status, data, _ = api.request("GET", "/health")
    r.expect("GET /health answers", status == 200 and isinstance(data, dict)
             and data.get("status") == "ok", ok="status ok", bad=f"HTTP {status}")
    status, data, _ = api.request("GET", "/openapi.json")
    paths = set(data["paths"]) if status == 200 and isinstance(data, dict) else set()
    needed = {"/scan", "/cbom", "/simulation", "/benchmark"}
    r.expect("all four API routes are registered", needed <= paths,
             ok=", ".join(sorted(needed)),
             bad=f"missing: {sorted(needed - paths)} (see docs/architecture.md, 'Registering the routers')")


def stage_discovery(r: Results, api, ctx):
    r.stage("Stage 1: Discovery (do the scanners find the right keys?)")
    files, plants, blinds = ctx["files"], ctx["plants"], ctx["blinds"]
    r.add("sample project", "NOTE", "observation",
          f"{len(files)} files, {len(plants)} planted keys "
          f"({sum(p['ext'] for p in plants)} missed by the original C++ scanner), "
          f"{len(blinds)} documented blind spots")

    results = {}
    for endpoint, include_ext in (("/scan", True), ("/cbom", True)):
        scanned = scan_all(api, endpoint, files)
        results[endpoint] = scanned
        bad_status = [rel for rel, (s, _) in scanned.items() if s != 200]
        r.expect(f"{endpoint}: every file scanned without error", not bad_status,
                 ok=f"{len(files)} files", bad=f"errors on {bad_status}")
        if bad_status:
            continue
        score = compare(scanned, plants, blinds, include_ext)
        r.metrics[endpoint] = {k: score[k] for k in ("expected", "tp", "fp", "fn", "precision", "recall")}
        r.expect(f"{endpoint}: finds every key it should ({score['tp']}/{score['expected']})",
                 score["fn"] == 0, ok="recall 1.0",
                 bad="missed: " + "; ".join(describe(p) for p in score["missed"]
                                            + [w[0] for w in score["wrong"]]))
        r.expect(f"{endpoint}: reports nothing it should not (false positives)",
                 score["fp"] == 0, ok="precision 1.0",
                 bad="unexpected: " + "; ".join(f"{rel}:{c['line']} {c['primitive']}"
                                                for rel, c in score["extras"]))

    def found_by(endpoint):
        return sorted((rel, c["line"], c["column"], c["primitive"], c["usage"], c["risk"]["score"])
                      for rel, c in components_of(results[endpoint]))

    r.expect("/scan and /cbom use one scanner and agree", found_by("/scan") == found_by("/cbom"),
             ok=f"{len(found_by('/scan'))} identical findings", bad="the endpoints disagree")

    # decoys
    decoy_files = [rel for rel, _, text in files
                   if rel == "crypto/symmetric.py"]
    decoy_findings = [c for rel, c in components_of(results["/cbom"]) if rel in decoy_files]
    r.expect("symmetric-only file (AES, Fernet, HMAC) gives zero findings",
             not decoy_findings, ok="0 findings", bad=f"{len(decoy_findings)} false findings")

    # blind spots: informational
    found_cbom = components_of(results["/cbom"])
    for blind in blinds:
        hit = [c for rel, c in found_cbom if rel == blind["file"] and c["line"] == blind["line"]]
        if not hit:
            outcome = "MISSED (expected: a documented blind spot)"
        elif hit[0]["key_size"] is None:
            outcome = "found, but key size unknown"
        else:
            outcome = "found with size (better than documented)"
        r.add(f"blind spot '{blind['label']}'", "NOTE", "observation",
              f"{blind['file']}:{blind['line']} -> {outcome}")

    ctx["scans"] = results
    ctx["cbom_components"] = [dict(c, file=rel) for rel, c in found_cbom]


def stage_risk(r: Results, api, ctx):
    r.stage("Stage 2: Risk scoring, CBOM and policy")
    comps = ctx["cbom_components"]
    scans = ctx["scans"]["/cbom"]
    valid_levels = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

    r.expect("every finding has a positive score and a valid level",
             all(c["risk"]["score"] > 0 and c["risk"]["level"] in valid_levels for c in comps),
             ok=f"{len(comps)} findings", bad="bad score or level found")

    consistent = all(
        d["cbom"]["summary"]["total_findings"] == len(d["cbom"]["components"])
        and d["cbom"]["summary"]["quantum_vulnerable"]
        == sum(1 for c in d["cbom"]["components"] if c["quantum_vulnerable"])
        for s, d in scans.values())
    r.expect("CBOM summary counts match the components in every file", consistent,
             ok="all files consistent", bad="a summary does not match its components")

    # Only keys that protect the same kind of data for the same purpose compare.
    rsa = sorted((c["key_size"], c["risk"]["score"],
                  (c["oman_data_classification"], c["exposure"], c["purpose"]))
                 for c in comps if c["primitive"] == "RSA" and c["key_size"])
    monotonic = all(a[1] >= b[1] for a in rsa for b in rsa if a[0] < b[0] and a[2] == b[2])
    r.expect("larger RSA keys never score higher than smaller ones", monotonic,
             ok="sizes " + ", ".join(f"{s}:{sc}" for s, sc, _ in sorted(set(rsa))),
             bad=f"unexpected ordering: {rsa}")

    levels = {c["risk"]["level"] for c in comps}
    r.expect("the risk score separates findings into at least three levels", len(levels) >= 3,
             ok=", ".join(sorted(levels)), bad=f"only {sorted(levels)}")

    # custom risk inputs change the score
    sample = next(f for f in ctx["files"] if f[0] == "auth/key_management.py")
    base = api.request("POST", "/cbom", {"source_code": sample[2], "language": "python"})[1]
    low = api.request("POST", "/cbom", {"source_code": sample[2], "language": "python",
                                        "data_value": 0})[1]
    r.expect("lower data_value gives lower risk scores (/cbom risk inputs work)",
             low["cbom"]["components"][0]["risk"]["score"]
             < base["cbom"]["components"][0]["risk"]["score"],
             ok=f"{base['cbom']['components'][0]['risk']['score']} -> "
                f"{low['cbom']['components'][0]['risk']['score']}", bad="score did not change")

    # policy
    vulnerable_file = scans["auth/key_management.py"][1]
    clean_file = scans["crypto/symmetric.py"][1]
    r.expect("project with RSA/ECC gets policy PQC_HYBRID",
             vulnerable_file["policy"]["crypto_mode"] == "PQC_HYBRID",
             ok="PQC_HYBRID", bad=vulnerable_file["policy"]["crypto_mode"])
    r.expect("symmetric-only file gets policy CLASSICAL",
             clean_file["policy"]["crypto_mode"] == "CLASSICAL",
             ok="CLASSICAL", bad=clean_file["policy"]["crypto_mode"])
    p = vulnerable_file["policy"]
    r.expect("hybrid policy names ML-KEM-768, keeps classical on, forbids fallback",
             p["pqc"]["algorithm"] == "ML-KEM-768" and p["classical"]["enabled"] is True
             and p["classical"]["fallback"] is False,
             ok="ML-KEM-768, classical.enabled=true, fallback=false",
             bad=json.dumps({"pqc": p.get("pqc"), "classical": p.get("classical")}))
    ctx["policy_hybrid"] = vulnerable_file["policy_yaml"]
    ctx["policy_classical"] = clean_file["policy_yaml"]


def stage_cli(r: Results, api, ctx, workdir):
    r.stage("Stage 3: Command line agrees with the API")
    for rel in ("auth/key_management.py", "transport/tls_setup.cpp"):
        out_dir = workdir / ("cli_" + rel.replace("/", "_"))
        out_dir.mkdir()
        command = [sys.executable, "-m", "app.scanner.run_scan", str(SAMPLE / rel),
                   "--output", str(out_dir / "cbom.json"), "--policy", str(out_dir / "config.yaml")]
        result = subprocess.run(command, cwd=BACKEND, capture_output=True, text=True)
        if result.returncode != 0 or not (out_dir / "cbom.json").exists():
            r.add(f"CLI scans {rel}", "FAIL", "functional",
                  (result.stderr.strip().splitlines() or ["no output"])[-1][:200])
            continue
        cli = json.loads((out_dir / "cbom.json").read_text())
        language = LANG_BY_SUFFIX[Path(rel).suffix]
        text = next(t for f, _, t in ctx["files"] if f == rel)
        status, api_data, _ = api.request("POST", "/scan", {
            "source_code": text, "language": language, "filename": rel})

        def key(c):
            return (c["line"], c["primitive"], c["key_size"], c["curve"], c["risk"]["score"])

        same = status == 200 and sorted(map(key, cli["components"])) == sorted(
            map(key, api_data["cbom"]["components"]))
        policy_ok = (out_dir / "config.yaml").exists()
        r.expect(f"CLI and /scan give identical results for {rel}", same and policy_ok,
                 ok=f"{len(cli['components'])} findings, policy file written",
                 bad="CLI and API disagree or no policy written")


def stage_shim(r: Results, ctx, workdir, options):
    r.stage("Stage 4: Policy file -> C++ shim (does the policy change behaviour?)")
    if options.skip_shim:
        r.add("shim stage", "SKIP", "functional", "--skip-shim given")
        return
    binary, note = find_or_build_shim(workdir)
    if binary is None:
        if note.startswith("COMPILE FAILED"):
            r.add("shim builds", "FAIL", "functional", note)
        else:
            r.add("shim stage", "SKIP", "functional", note)
        return
    try:
        subprocess.run([str(binary)], capture_output=True)
    except OSError as error:            # Windows security policy, for example
        r.add("shim stage", "SKIP", "functional",
              f"this computer refuses to run the shim ({error.strerror}); "
              "run 'docker compose run --rm tests'")
        return
    r.add("shim demo ready", "NOTE", "observation", note)

    code, out, err = run_demo(binary, ctx["policy_hybrid"], workdir, "hybrid")
    r.expect("generated hybrid policy -> shim builds a HYBRID provider",
             code == 0 and "PQC_HYBRID" in out and "hybrid(" in out,
             ok=next((l for l in out.splitlines() if l.startswith("Provider")), "").strip(),
             bad=f"exit {code}: {(out + err).strip()[:150]}")
    r.expect("hybrid key exchange: both sides derive the same secret",
             "Shared secrets match: yes" in out, ok="secrets match", bad="secrets differ")

    code, out, err = run_demo(binary, ctx["policy_classical"], workdir, "classical")
    r.expect("generated classical policy -> shim builds a CLASSICAL provider",
             code == 0 and "CLASSICAL" in out and "hybrid(" not in out,
             ok=next((l for l in out.splitlines() if l.startswith("Provider")), "").strip(),
             bad=f"exit {code}: {(out + err).strip()[:150]}")

    tampered = ctx["policy_hybrid"].replace("enabled: true", "enabled: false")
    code, out, err = run_demo(binary, tampered, workdir, "tampered")
    r.expect("tampered policy (classical disabled in hybrid mode) is REFUSED",
             code != 0 and "classical" in (out + err).lower(),
             ok=(err.strip() or out.strip())[:90], bad=f"shim accepted it: exit {code}")

    code, out, err = run_demo(binary, "crypto_mode: QUANTUM_MAGIC\n", workdir, "garbage")
    r.expect("unknown crypto_mode is REFUSED", code != 0 and "unknown" in (out + err).lower(),
             ok=(err.strip() or out.strip())[:90], bad=f"exit {code}")

    result = subprocess.run([str(binary), str(workdir / "does_not_exist.yaml")],
                            capture_output=True, text=True)
    r.expect("missing policy file is REFUSED with a clear error",
             result.returncode != 0 and "cannot read" in (result.stdout + result.stderr).lower(),
             ok=(result.stderr.strip() or result.stdout.strip())[:90], bad=f"exit {result.returncode}")


def stage_migration(r: Results, api, ctx, options):
    r.stage("Stage 5: Migration simulation (plan vs. reality)")

    # --- Mosca's inequality checked against an independent formula -------
    scenarios = [
        # vulnerable components, per year, shelf life X, years to CRQC Z
        (10, 2, 10, 15), (10, 2, 10, 14), (3, 1, 5, 20), (0, 2, 30, 5), (7, 2.5, 8, 12),
    ]
    wrong = []
    for n, per_year, x, z in scenarios:
        status, data, _ = api.request("POST", "/simulation", {
            "vulnerable_components": n, "components_per_year": per_year,
            "shelf_life_years": x, "years_to_crqc": z})
        y = math.ceil(n / per_year) if n else 0
        expect = {"migration_years": y, "at_risk": x + y > z,
                  "exposure_years": max(0, x + y - z), "slack_years": z - (x + y)}
        got = data.get("assessment", {}) if status == 200 and isinstance(data, dict) else {}
        if not got or any(abs(float(got.get(k, 1e9)) - float(v)) > 0.011 for k, v in expect.items()):
            wrong.append(f"n={n},rate={per_year},X={x},Z={z}: expected {expect}, got {got}")
    r.expect(f"Mosca's inequality matches a hand-computed formula ({len(scenarios)} scenarios)",
             not wrong, ok="all scenarios agree", bad=" | ".join(wrong)[:300])

    comps = ctx["cbom_components"]
    per_year = 2
    if not isinstance(api, InProcessApi):
        r.add("plan ordering and year-by-year rescan", "SKIP", "functional",
              "needs in-process access to the planner (run without --live)")
        return

    from app.risk.simulation import migration_plan
    plan = migration_plan(comps, per_year)
    vulnerable = [c for c in comps if c["quantum_vulnerable"]]
    r.expect("plan covers every vulnerable finding exactly once",
             sum(len(s["migrated"]) for s in plan["schedule"]) == len(vulnerable)
             and plan["years_needed"] == math.ceil(len(vulnerable) / per_year),
             ok=f"{len(vulnerable)} findings in {plan['years_needed']} years at {per_year}/year",
             bad=f"plan has {plan['years_needed']} years for {len(vulnerable)} findings")

    score_of = {(c["file"], c["line"]): c["risk"]["score"] for c in comps}
    sequence = [score_of[(m["file"], m["line"])] for s in plan["schedule"] for m in s["migrated"]]
    r.expect("plan migrates the highest-risk findings first",
             all(sequence[i] >= sequence[i + 1] for i in range(len(sequence) - 1)),
             ok="scores in plan order: " + ", ".join(f"{s:g}" for s in sequence),
             bad=f"scores out of order: {sequence}")

    # --- execute the plan on a copy of the project, rescan each year ------
    project = {rel: [language, text] for rel, language, text in ctx["files"]}
    migrated = set()
    all_ok, notes = True, []
    for step in plan["schedule"]:
        by_file = {}
        for item in step["migrated"]:
            by_file.setdefault(item["file"], []).append(item["line"])
            migrated.add((item["file"], item["line"]))
        try:
            for rel, lines in by_file.items():
                project[rel][1] = migrate_file_text(project[rel][1], project[rel][0], lines)
        except ValueError as error:
            r.add(f"year {step['year']}: apply fixes", "FAIL", "functional", str(error))
            all_ok = False
            break

        rescanned = scan_all(api, "/cbom", [(rel, lang, text) for rel, (lang, text) in project.items()])
        remaining = {(rel, c["line"]) for rel, c in components_of(rescanned)
                     if c["quantum_vulnerable"] and (rel, c["line"]) in score_of}
        expected = {k for k in score_of if k not in migrated}
        remaining_score = round(sum(score_of[k] for k in remaining), 2)
        year_ok = (remaining == expected and len(expected) == step["remaining_components"]
                   and abs(remaining_score - step["remaining_risk_score"]) < 0.02)
        all_ok &= year_ok
        notes.append(f"year {step['year']}: plan says {step['remaining_components']} left "
                     f"(risk {step['remaining_risk_score']}), rescan finds {len(remaining)} "
                     f"(risk {remaining_score})" + ("" if year_ok else "  <-- MISMATCH"))
    for line in notes:
        r.add("rescan after fixes", "PASS" if "MISMATCH" not in line else "FAIL", "functional", line)
    r.expect("after the last year the scanner reports zero findings for planted keys", all_ok and not
             [1 for k in score_of if k not in migrated], ok="0 remaining", bad="findings remain")

    # --- what the scanner can no longer see -------------------------------
    leftover_blind = [b for b in ctx["blinds"] if (b["file"], b["line"]) not in migrated]
    r.add("residual risk after 'full migration'", "NOTE", "observation",
          (f"{len(leftover_blind)} known key(s) the scanner cannot see remain "
           f"({', '.join(b['label'] for b in leftover_blind)}). " if leftover_blind else "")
          + "A clean scan is not proof of safety: real code can hide keys in ways this "
          "sample does not")

    # policy after migration (design observation)
    rescanned = scan_all(api, "/cbom", [(rel, lang, text) for rel, (lang, text) in project.items()])
    modes = {d["policy"]["crypto_mode"] for s, d in rescanned.values() if s == 200}
    r.add("policy after migration", "NOTE", "observation",
          f"every file now gets {sorted(modes)}: the generator only looks for vulnerable code, "
          "so it cannot express 'already migrated to PQC'")

    # shape of the project-level view
    r.add("API scope", "NOTE", "observation",
          "the API scans one file per request; use the command line to scan a whole folder "
          "into one CBOM")


def stage_robustness(r: Results, api, options):
    r.stage("Stage 6: Robustness (bad, huge and hostile input)")
    if options.skip_stress:
        r.add("robustness stage", "SKIP", "robustness", "--skip-stress given")
        return

    def post(endpoint, **body):
        return api.request("POST", endpoint, body)

    py = "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"

    def row(name, endpoint, body, want, max_seconds=None, known=""):
        status, data, elapsed = api.request("POST", endpoint, body)
        fine = status in want and (max_seconds is None or elapsed <= max_seconds)
        detail = f"HTTP {status} in {elapsed:.2f}s"
        if not fine:
            detail += f" (wanted {sorted(want)}" + (f" within {max_seconds}s" if max_seconds else "") + ")"
        r.expect(name, fine, ok=detail, bad=detail, kind="robustness", known_issue=known)

    for endpoint in ("/scan", "/cbom"):
        row(f"{endpoint}: invalid Python syntax -> clean 400", endpoint,
            {"source_code": "def (", "language": "python"}, {400})
        row(f"{endpoint}: empty source -> 422", endpoint, {"source_code": "", "language": "python"}, {422})
        row(f"{endpoint}: oversized source (100,001 chars) -> 422", endpoint,
            {"source_code": "x" * 100001, "language": "python"}, {422})
        row(f"{endpoint}: unknown language -> 422", endpoint,
            {"source_code": py, "language": "java"}, {422})
        row(f"{endpoint}: null bytes in source -> clean 400", endpoint,
            {"source_code": "x = 1\x00\n", "language": "python"}, {400})
        row(f"{endpoint}: unicode identifiers and text -> 200", endpoint,
            {"source_code": "名前 = 'héllo 🔐'\n", "language": "python"}, {200})

    deep = "x = " + "1+" * 40000 + "1\n"
    row("/scan: deeply nested Python -> clean 400 (not a 500)", "/scan",
        {"source_code": deep, "language": "python"}, {400},
        known="docs/threat-model.md T3: regression in /scan deeply nested Python handling")
    row("/cbom: deeply nested Python -> clean 400", "/cbom",
        {"source_code": deep, "language": "python"}, {400})
    row("/simulation: deeply nested Python -> clean 400", "/simulation",
        {"source_code": deep, "language": "python"}, {400})

    stress = "RSA_generate_key_ex(" + " " * 90000
    row("/scan: crafted C++ (90,000 spaces) answers within 1 second", "/scan",
        {"source_code": stress, "language": "cpp"}, {200}, max_seconds=1.0,
        known="docs/threat-model.md T4: regression in crafted C++ regex handling")
    row("/cbom: crafted C++ (90,000 spaces) answers within 1 second", "/cbom",
        {"source_code": stress, "language": "cpp"}, {200}, max_seconds=1.0)

    many = "from Crypto.PublicKey import RSA\n" + "k = RSA.generate(2048)\n" * 4000
    row("/cbom: 4,000 findings in one file (about 90,000 chars) within 2 seconds", "/cbom",
        {"source_code": many[:100000], "language": "python"}, {200}, max_seconds=2.0)

    status, _, _ = api.request("POST", "/scan", raw=b"{this is not json")
    r.expect("malformed JSON body -> 422", status == 422, ok=f"HTTP {status}",
             bad=f"HTTP {status}", kind="robustness")
    status, _, _ = api.request("GET", "/scan")
    r.expect("wrong HTTP method -> 405", status == 405, ok=f"HTTP {status}",
             bad=f"HTTP {status}", kind="robustness")

    status, data, _ = api.request("GET", "/health")
    r.expect("server is still healthy after all of the above",
             status == 200, ok="GET /health answers ok", bad=f"HTTP {status}", kind="robustness")


def stage_benchmark(r: Results, api):
    r.stage("Stage 7: Built-in benchmark agrees")
    status, data, _ = api.request("GET", "/benchmark?repeats=1")
    if status != 200 or not isinstance(data, dict):
        r.add("GET /benchmark", "FAIL", "functional", f"HTTP {status}")
        return
    scanners = data["accuracy"]["by_scanner"]
    r.expect("benchmark: the Python and C++ scanners are exact on its corpus",
             all(scanners[k]["fp"] == 0 and scanners[k]["fn"] == 0 for k in ("python", "cpp_ast")),
             ok="f1 = " + ", ".join(f"{k} {v['f1']}" for k, v in scanners.items()),
             bad=json.dumps({k: scanners[k] for k in ("python", "cpp_ast")}))
    limits = data["accuracy"]["known_limitations"]
    r.add("benchmark: documented limitations", "NOTE", "observation",
          f"{sum(not x['handled_correctly'] for x in limits)} of {len(limits)} known-limitation "
          "cases are still (correctly) unhandled")


def stage_frontend(r: Results, options):
    r.stage("Stage 8: Web UI builds")
    if not options.with_frontend:
        r.add("frontend build", "SKIP", "functional", "not requested; use --with-frontend")
        return
    npm = shutil.which("npm")
    if not npm:
        r.add("frontend build", "SKIP", "functional", "npm not found")
        return
    for label, command in (("npm install", [npm, "install", "--no-audit", "--no-fund"]),
                           ("npm run build", [npm, "run", "build"])):
        result = subprocess.run(command, cwd=FRONTEND, capture_output=True, text=True)
        tail = (result.stdout + result.stderr).strip().splitlines()
        r.expect(label, result.returncode == 0, ok="ok",
                 bad=(tail[-1] if tail else "failed")[:200])
        if result.returncode != 0:
            return


# ============================================================================
# Report
# ============================================================================


def write_reports(r: Results, api, started):
    OUTPUT.mkdir(exist_ok=True)
    summary = summarise(r)
    data = {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "mode": api.label, "seconds": round(time.time() - started, 1),
        "summary": summary, "metrics": r.metrics,
        "checks": [c.__dict__ for c in r.checks],
    }
    (OUTPUT / "report.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    lines = [
        "# PQC-Agility-Lab: system simulation report", "",
        f"Run: {data['generated']} ({api.label}, {data['seconds']} s)", "",
        f"**Functional checks:** {summary['functional_pass']} of {summary['functional_total']} passed  ",
        f"**Robustness checks:** {summary['robustness_pass']} of {summary['robustness_total']} passed  ",
        f"**Verdict:** {summary['verdict']}", "",
    ]
    if r.metrics:
        lines += ["## Scanner accuracy on the sample project", "",
                  "| Endpoint | Planted keys expected | Found | False positives | Missed | Precision | Recall |",
                  "|---|---|---|---|---|---|---|"]
        for endpoint, m in r.metrics.items():
            lines.append(f"| `{endpoint}` | {m['expected']} | {m['tp']} | {m['fp']} | {m['fn']} "
                         f"| {m['precision']:.2f} | {m['recall']:.2f} |")
        lines.append("")
    stage = None
    for c in r.checks:
        if c.stage != stage:
            stage = c.stage
            lines += ["", f"## {stage}", "", "| Result | Check | Detail |", "|---|---|---|"]
        detail = c.detail.replace("|", "/")
        if c.known_issue and c.status == "FAIL":
            detail += f" **Known issue:** {c.known_issue}"
        lines.append(f"| {c.status} | {c.name} | {detail} |")
    failures = r.functional_failures + r.robustness_failures
    if failures:
        lines += ["", "## Problems found", ""]
        for c in failures:
            lines.append(f"- **{c.name}** ({c.kind}): {c.detail}"
                         + (f" _{c.known_issue}_" if c.known_issue else ""))
    notes = [c for c in r.checks if c.status == "NOTE" and c.kind == "observation"
             and c.stage.startswith(("Stage 1", "Stage 2", "Stage 5"))]
    if notes:
        lines += ["", "## Observations", ""]
        lines += [f"- **{c.name}:** {c.detail}" for c in notes]
    lines += ["", "## What this does and does not prove", "",
              "- It proves the pieces work together on one realistic, hand-built project whose "
              "keys were planted on purpose.",
              "- It does **not** prove the scanner works on arbitrary real-world code: the sample "
              "project was written by the same team as the scanner.",
              "- The shim has its own cryptography tests; a passing shim stage here proves the *policy "
              "mechanism*, not cryptographic security."]
    (OUTPUT / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def summarise(r: Results):
    f_total = sum(1 for c in r.checks if c.kind == "functional" and c.status in ("PASS", "FAIL"))
    f_pass = r.count("PASS", "functional")
    b_total = sum(1 for c in r.checks if c.kind == "robustness" and c.status in ("PASS", "FAIL"))
    b_pass = r.count("PASS", "robustness")
    if r.functional_failures:
        verdict = f"DOES NOT WORK: {len(r.functional_failures)} functional check(s) failed"
    elif r.robustness_failures:
        verdict = (f"WORKS, with {len(r.robustness_failures)} robustness problem(s) "
                   "(see 'Problems found')")
    else:
        verdict = "WORKS: every check passed"
    return {"functional_pass": f_pass, "functional_total": f_total,
            "robustness_pass": b_pass, "robustness_total": b_total,
            "skipped": r.count("SKIP"), "verdict": verdict}


# ============================================================================
# Entry points
# ============================================================================


@dataclass
class Options:
    live: Optional[str] = None
    skip_shim: bool = False
    skip_stress: bool = False
    with_frontend: bool = False
    quiet: bool = False
    write_report: bool = True


def run_all(options: Options) -> Results:
    started = time.time()
    r = Results(quiet=options.quiet)
    api = LiveApi(options.live) if options.live else InProcessApi()
    workdir = Path(tempfile.mkdtemp(prefix="pqc_sim_"))

    def guarded(stage_function, *args):
        try:
            stage_function(*args)
        except Exception as error:   # a crashing stage is a finding, not a crash
            r.add(f"{r.current_stage or 'stage'} crashed", "FAIL", "functional",
                  f"{type(error).__name__}: {error}")

    try:
        files, plants, blinds = load_ground_truth(SAMPLE)
        ctx = {"files": files, "plants": plants, "blinds": blinds}
        guarded(stage_environment, r, api, options)
        if r.functional_failures:                      # no point continuing
            return r
        guarded(stage_discovery, r, api, ctx)
        if "cbom_components" in ctx:
            guarded(stage_risk, r, api, ctx)
            guarded(stage_cli, r, api, ctx, workdir)
            if "policy_hybrid" in ctx:
                guarded(stage_shim, r, ctx, workdir, options)
            guarded(stage_migration, r, api, ctx, options)
        guarded(stage_robustness, r, api, options)
        guarded(stage_benchmark, r, api)
        guarded(stage_frontend, r, options)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
        if options.write_report:
            write_reports(r, api, started)
    return r


def main():
    parser = argparse.ArgumentParser(
        description="End-to-end simulation of PQC-Agility-Lab on a sample project.")
    parser.add_argument("--live", metavar="URL",
                        help="test a running server (e.g. http://127.0.0.1:8000) instead of in-process")
    parser.add_argument("--skip-shim", action="store_true", help="do not compile or run the C++ shim")
    parser.add_argument("--skip-stress", action="store_true", help="skip the robustness stage")
    parser.add_argument("--with-frontend", action="store_true",
                        help="also run npm install and npm run build")
    parser.add_argument("--strict", action="store_true",
                        help="exit non-zero when robustness checks fail too")
    parser.add_argument("--quiet", action="store_true", help="print only the summary")
    args = parser.parse_args()

    started = time.time()
    options = Options(live=args.live, skip_shim=args.skip_shim, skip_stress=args.skip_stress,
                      with_frontend=args.with_frontend, quiet=args.quiet)
    results = run_all(options)
    summary = summarise(results)

    print("\n" + "=" * 70)
    print(f"Functional : {summary['functional_pass']}/{summary['functional_total']} passed")
    print(f"Robustness : {summary['robustness_pass']}/{summary['robustness_total']} passed")
    print(f"Skipped    : {summary['skipped']}")
    print(f"Verdict    : {summary['verdict']}")
    print(f"Time       : {time.time() - started:.1f} s")
    print(f"Report     : {OUTPUT / 'report.md'}")
    print("=" * 70)

    if results.functional_failures:
        sys.exit(1)
    if args.strict and results.robustness_failures:
        sys.exit(2)


if __name__ == "__main__":
    main()
