"""
Runs the end-to-end system simulation (system_simulation/run_simulation.py)
as part of the normal test suite.

Only the FUNCTIONAL checks are enforced here.  The robustness stage is left
out on purpose: it is a stress test and is meant to be read, not to fail the
build.  Run the simulation directly to see everything:

    python system_simulation/run_simulation.py

If the shim cannot be built or run here, its stage is skipped, not failed.
`docker compose run --rm tests` runs it.
"""

import importlib.util
import sys
from pathlib import Path

import pytest

SIMULATION = Path(__file__).resolve().parents[2] / "system_simulation" / "run_simulation.py"


@pytest.fixture(scope="module")
def results():
    spec = importlib.util.spec_from_file_location("run_simulation", SIMULATION)
    module = importlib.util.module_from_spec(spec)
    sys.modules["run_simulation"] = module
    spec.loader.exec_module(module)
    return module.run_all(
        module.Options(skip_stress=True, quiet=True, write_report=False)
    )


def test_every_functional_check_passes(results):
    failures = [
        f"[{c.stage}] {c.name}: {c.detail}" for c in results.functional_failures
    ]
    assert not failures, "\n" + "\n".join(failures)


def test_the_simulation_really_ran_its_checks(results):
    # Guards against a silently empty run (for example a stage that crashed).
    # The shim stage adds six more where it can run.
    assert results.count("PASS", "functional") >= 28
