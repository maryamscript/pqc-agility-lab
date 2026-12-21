
import argparse

from pathlib import Path

from app.scanner.paths import scan_path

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

    findings, skipped = scan_path(input_file)

    print(f"Findings discovered: {len(findings)}")

    if skipped:

        print(f"Files skipped (NOT scanned): {len(skipped)}")

        for item in skipped:

            print(f"  {item.file}: {item.reason}")

    # Generate CBOM and risk assessment

    cbom = create_cbom(findings)

    # An honest report says what was not looked at

    if skipped:

        cbom["skipped_files"] = [item._asdict() for item in skipped]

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


if __name__ == "__main__":
    main()
