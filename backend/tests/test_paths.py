"""Scanning folders from disk and from the command line."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from app.scanner.paths import scan_path

REPO = Path(__file__).resolve().parents[2]
RSA = "from Crypto.PublicKey import RSA\nRSA.generate(2048)\n"


@pytest.fixture
def project(tmp_path):
    def write(name, data):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())

    write("src/keys.py", RSA)
    write("src/with_bom.py", b"\xef\xbb\xbf" + RSA.encode())
    write("src/net.cpp", "void f() { EVP_RSA_gen(3072); }")
    write("src/readme.txt", RSA)
    write("bad/latin.c", b"// caf\xe9\nvoid f(void) { EVP_RSA_gen(2048); }")
    write("bad/python2.py", "print 'hello'\n")
    write("bad/nested.py", "x = " + "1+" * 40000 + "1\n")
    write("large.py", "# " + "x" * 150_000 + "\n" + RSA)
    for folder in (".git", "node_modules/a", "build", "vendor", "Third_Party", "src/.venv"):
        write(f"{folder}/keys.py", RSA)
    write("my_env/pyvenv.cfg", "")
    write("my_env/keys.py", RSA)
    return tmp_path


def test_folder_scan(project):
    findings, skipped = scan_path(project)
    assert [(f.file, f.key_size) for f in findings] == [
        ("large.py", 2048), ("src/keys.py", 2048), ("src/net.cpp", 3072),
        ("src/with_bom.py", 2048)]
    assert sorted(s.file for s in skipped) == [
        "bad/latin.c", "bad/nested.py", "bad/python2.py"]
    assert all(s.reason for s in skipped)


def test_single_file(project):
    findings, skipped = scan_path(project / "src" / "keys.py")
    assert len(findings) == 1 and skipped == []


def test_single_file_errors_are_raised(project):
    with pytest.raises(SyntaxError):
        scan_path(project / "bad" / "python2.py")
    with pytest.raises(ValueError):
        scan_path(project / "src" / "readme.txt")
    with pytest.raises(FileNotFoundError):
        scan_path(project / "missing")


def test_command_line_on_a_folder(project, tmp_path_factory):
    out = tmp_path_factory.mktemp("out")
    result = subprocess.run(
        [sys.executable, "-m", "app.scanner.run_scan", str(project),
         "--output", str(out / "cbom.json"), "--policy", str(out / "config.yaml")],
        cwd=REPO / "backend", capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "NOT scanned" in result.stdout
    cbom = json.loads((out / "cbom.json").read_text())
    assert cbom["summary"]["total_findings"] == 4
    assert len(cbom["skipped_files"]) == 3
    assert (out / "config.yaml").exists()


def test_sample_project_keys_are_all_found():
    findings, skipped = scan_path(REPO / "system_simulation" / "sample_project")
    assert skipped == []
    # nine planted keys plus the three former blind spots
    assert len(findings) == 12
    assert not any(f.file == "crypto/symmetric.py" for f in findings)
