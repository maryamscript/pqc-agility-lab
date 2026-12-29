"""Scanning folders from disk and from the command line."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from app.scanner.paths import scan, scan_path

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
    write("src/latin.c", b"// caf\xe9\nvoid f(void) { EVP_RSA_gen(2048); }")
    write("bad/utf16.c", "void f(void) { EVP_RSA_gen(2048); }".encode("utf-16"))
    write("bad/python2.py", "print 'RSA'\n")
    write("bad/nested.py", "RSA = " + "1+" * 40000 + "1\n")
    write("large.py", "# " + "x" * 150_000 + "\n" + RSA)
    for folder in (".git", "node_modules/a", "build", "vendor", "Third_Party", "src/.venv"):
        write(f"{folder}/keys.py", RSA)
    write("my_env/pyvenv.cfg", "")
    write("my_env/keys.py", RSA)
    return tmp_path


def test_folder_scan(project):
    findings, skipped = scan_path(project)
    assert [(f.file, f.key_size) for f in findings] == [
        ("large.py", 2048), ("src/keys.py", 2048), ("src/latin.c", 2048), ("src/net.cpp", 3072),
        ("src/with_bom.py", 2048)]
    assert sorted(s.file for s in skipped) == [
        "bad/nested.py", "bad/python2.py", "bad/utf16.c"]
    assert all(s.reason for s in skipped)


def test_files_and_lines_are_counted(project):
    result = scan(project)
    assert (result.files, result.lines) == (5, 10)
    assert scan(project / "src" / "keys.py").lines == 2


def test_a_file_that_names_a_strange_encoding_does_not_stop_the_scan(tmp_path):
    (tmp_path / "keys.py").write_text(RSA)
    (tmp_path / "odd.py").write_bytes(b"# coding: zlib_codec\nx = '\xff'\n")
    findings, skipped = scan_path(tmp_path)
    assert len(findings) == 1
    assert skipped == [("odd.py", "unknown encoding zlib_codec")]


def test_a_folder_that_cannot_be_opened_is_reported(tmp_path, monkeypatch):
    (tmp_path / "keys.py").write_text(RSA)
    (tmp_path / "closed").mkdir()
    scandir = os.scandir

    def refuse(path):
        if str(path).rstrip("/").endswith("closed"):
            raise PermissionError(path)
        return scandir(path)

    monkeypatch.setattr(os, "scandir", refuse)
    result = scan(tmp_path)
    assert len(result.findings) == 1 and result.left_out == ["closed"]


def test_broken_python_without_a_crypto_word_has_nothing_to_find(tmp_path):
    (tmp_path / "old.py").write_text("print 'hello'\n")
    assert scan(tmp_path)[1:4] == ([], 1, 1)
    with pytest.raises(SyntaxError):
        scan(tmp_path / "old.py")           # asked for this one file: say it is broken


def test_sharing_the_work_does_not_change_the_result(project):
    assert scan(project, workers=3) == scan(project, workers=1)


def test_python_files_may_name_their_encoding(tmp_path):
    (tmp_path / "old.py").write_bytes(b"# coding: latin-1\nname = '\xe9'\n" + RSA.encode())
    (tmp_path / "wrong.py").write_bytes(b"name = '\xe9'\n" + RSA.encode())
    result = scan(tmp_path)
    assert [f.file for f in result.findings] == ["old.py"]
    assert [s.file for s in result.skipped] == ["wrong.py"]


def test_a_library_is_not_scanned_as_its_own_user(tmp_path):
    use = "import rsa\nrsa.newkeys(2048)\n"
    (tmp_path / "app.py").write_text(use)
    assert len(scan(tmp_path).findings) == 1
    (tmp_path / "rsa").mkdir()
    (tmp_path / "rsa" / "__init__.py").write_text("")
    assert scan(tmp_path).findings == []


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
    assert cbom["scanned"] == {"files": 5, "lines": 10}
    assert "Checked: 5 files, 10 lines of code" in result.stdout
    assert cbom["summary"]["total_findings"] == 5
    assert len(cbom["skipped_files"]) == 3
    assert (out / "config.yaml").exists()


def test_sample_project_keys_are_all_found():
    findings, skipped = scan_path(REPO / "system_simulation" / "sample_project")
    assert skipped == []
    # nine planted keys plus the three former blind spots
    assert len(findings) == 12
    assert not any(f.file == "crypto/symmetric.py" for f in findings)


def run_cli(folder, out, **environment):
    return subprocess.run(
        [sys.executable, "-m", "app.scanner.run_scan", str(folder),
         "--output", str(out / "cbom.json"), "--policy", str(out / "config.yaml")],
        cwd=REPO / "backend", capture_output=True,
        env={**os.environ, **environment})


def test_left_out_folders_are_reported(project, tmp_path_factory):
    out = tmp_path_factory.mktemp("out")
    printed = run_cli(project, out).stdout.decode()
    listed = json.loads((out / "cbom.json").read_text())["left_out_folders"]
    assert listed == ["Third_Party", "build", "my_env", "node_modules", "vendor"]
    assert "Folders left out (NOT scanned): Third_Party, build" in printed


@pytest.mark.skipif(sys.platform != "win32", reason="junctions exist only on Windows")
def test_windows_junctions_are_not_followed(project, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (outside / "keys.py").write_text(RSA)
    for name, target in (("linked", outside), ("loop", project)):
        subprocess.run(["cmd", "/c", "mklink", "/J", str(project / name), str(target)],
                       check=True, capture_output=True)
    findings, _ = scan_path(project)
    assert len(findings) == 5


def test_names_the_terminal_cannot_show(tmp_path, tmp_path_factory):
    folder = tmp_path / "\u0645\u0634\u0631\u0648\u0639"        # an Arabic name
    folder.mkdir()
    (folder / "keys.py").write_text(RSA)
    result = run_cli(folder, tmp_path_factory.mktemp("out"), PYTHONIOENCODING="cp1252")
    assert result.returncode == 0, result.stderr


def test_unreadable_files_do_not_count_as_clean(tmp_path, tmp_path_factory):
    out = tmp_path_factory.mktemp("out")
    empty = run_cli(tmp_path, out)
    assert empty.returncode == 1 and b"No Python or C/C++ files" in empty.stderr
    assert not (out / "config.yaml").exists()

    (tmp_path / "keys.py").write_text(RSA, encoding="utf-16")
    assert b"stays hybrid" in run_cli(tmp_path, out).stdout
    assert "crypto_mode: PQC_HYBRID" in (out / "config.yaml").read_text()
