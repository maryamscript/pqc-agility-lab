
import argparse
import sys
import time

from pathlib import Path

from app.scanner.paths import scan

from app.risk.cbom import (
    GENERATED_DIR,
    create_cbom,
    save_cbom,
    generate_policy,
)


# --------------------------------------------------------------
# Unified scanning pipeline
# --------------------------------------------------------------

def run_scan(
    input_file: str,
    output_file: str | Path = GENERATED_DIR / "cbom.json",
    policy_file: str | Path = GENERATED_DIR / "config.yaml",
) -> dict:

    print(f"Scanning: {input_file}")

    # Large folders are shared between several processor cores

    started = time.perf_counter()

    findings, skipped, files, lines, left_out = scan(input_file, workers=None)

    if not files and not skipped:

        raise ValueError(f"No Python or C/C++ files to scan in {input_file}")

    print(
        f"Checked: {files:,} files, {lines:,} lines of code "
        f"in {time.perf_counter() - started:.1f} seconds"
    )

    print(f"Findings discovered: {len(findings)}")

    if skipped:

        print(f"Files skipped (NOT scanned): {len(skipped)}")

        for item in skipped:

            print(f"  {item.file}: {item.reason}")

    # Hidden folders and __pycache__ are never source code, so do not list them

    left_out = [
        folder for folder in left_out
        if not Path(folder).name.startswith((".", "__"))
    ]

    if left_out:

        print(f"Folders left out (NOT scanned): {', '.join(left_out)}")

    # Generate CBOM and risk assessment

    cbom = create_cbom(findings)

    cbom["scanned"] = {"files": files, "lines": lines}

    # An honest report says what was not looked at

    if skipped:

        cbom["skipped_files"] = [item._asdict() for item in skipped]

    if left_out:

        cbom["left_out_folders"] = left_out

    # Save CBOM

    save_cbom(
        cbom,
        output_file
    )

    # Generate and save migration policy

    generate_policy(
        cbom,
        policy_file
    )

    return cbom


# --------------------------------------------------------------
# Command-line interface
# --------------------------------------------------------------

def main():

    parser = argparse.ArgumentParser(
        description=(
            "PQC-Agility-Lab multi-language crypto scanner"
        )
    )

    parser.add_argument(
        "input",
        help="Source file or folder to scan"
    )

    parser.add_argument(
        "--output",
        default=GENERATED_DIR / "cbom.json",
        help="Output CBOM JSON file"
    )

    parser.add_argument(
        "--policy",
        default=GENERATED_DIR / "config.yaml",
        help="Output policy YAML file"
    )

    args = parser.parse_args()

    try:

        cbom = run_scan(
            input_file=args.input,
            output_file=args.output,
            policy_file=args.policy
        )

    except (OSError, ValueError, SyntaxError) as error:

        parser.exit(
            status=1,
            message=f"Scan failed: {error}\n"
        )

    print()
    print("Scan complete.")

    print(
        f"Total findings: "
        f"{cbom['summary']['total_findings']}"
    )

    print(
        f"Quantum-vulnerable findings: "
        f"{cbom['summary']['quantum_vulnerable']}"
    )

    if cbom.get("skipped_files") and not cbom["summary"]["quantum_vulnerable"]:

        print(
            "Some files could not be read, so the policy stays hybrid: "
            "this is not proof that the code is clean."
        )


if __name__ == "__main__":
    # A file name the terminal cannot show must not stop the scan
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")
    main()
