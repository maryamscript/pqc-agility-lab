"""
Loads the risk rules file: which data classification and exposure apply to a
source file. See rules.yaml for the format and its caveats.
"""

import os

from dataclasses import dataclass
from fnmatch import fnmatchcase
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.risk.scoring import MAX_VALUE, MAX_WEIGHT


DEFAULT_RULES_FILE = Path(__file__).with_name("rules.yaml")
RULES_ENV_VAR = "PQC_RISK_RULES"


class RulesError(ValueError):
    """The rules file is missing or wrong. The message says what to fix."""


@dataclass(frozen=True)
class DataContext:
    """What the rules say about one source file."""

    classification: str
    exposure: str
    data_value: float
    exposure_weight: float


@dataclass(frozen=True)
class RiskRules:
    default: DataContext
    rules: tuple[tuple[tuple[str, ...], DataContext], ...]

    def context_for(self, file: str) -> DataContext:
        path = _matchable_path(file)
        for patterns, context in self.rules:
            if any(fnmatchcase(path, pattern) for pattern in patterns):
                return context
        return self.default


def _matchable_path(file: str) -> str:
    path = file.replace("\\", "/").lower()
    parts = [p for p in path.split("/") if p not in ("", ".", "..")]

    # The outer folders of an absolute path describe the computer, not the
    # project ("C:/Users/x/tests/..."), so only the file's own folder counts.
    if path.startswith("/") or path[1:2] == ":":
        parts = parts[-2:]

    return "/" + "/".join(parts)


# --------------------------------------------------------------
# Loading and validation
# --------------------------------------------------------------

def _numbers(data: dict, key: str, maximum: float) -> dict[str, float]:
    values = data.get(key)
    if not isinstance(values, dict) or not values:
        raise RulesError(f"'{key}' must map at least one name to a number")

    for name, value in values.items():
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not 0 <= value <= maximum
        ):
            raise RulesError(
                f"{key}.{name} must be a number from 0 to {maximum:g}, got {value!r}"
            )

    return {str(name): float(value) for name, value in values.items()}


def _context(entry: Any, where: str, values: dict, weights: dict) -> DataContext:
    if not isinstance(entry, dict):
        raise RulesError(f"{where} must have 'classification' and 'exposure'")

    names = []
    for key, known in (("classification", values), ("exposure", weights)):
        name = entry.get(key)
        if not isinstance(name, str) or name not in known:
            raise RulesError(
                f"{where}: unknown {key} {name!r}; use one of {', '.join(known)}"
            )
        names.append(name)

    return DataContext(*names, values[names[0]], weights[names[1]])


def parse_rules(data: Any) -> RiskRules:
    if not isinstance(data, dict):
        raise RulesError("the rules file must be a YAML mapping")

    if data.get("version") != 1:
        raise RulesError(f"unsupported rules version {data.get('version')!r}; use 1")

    values = _numbers(data, "classifications", MAX_VALUE)
    weights = _numbers(data, "exposures", MAX_WEIGHT)
    default = _context(data.get("default"), "default", values, weights)

    entries = data.get("rules") or []
    if not isinstance(entries, list):
        raise RulesError("'rules' must be a list")

    rules = []
    for number, entry in enumerate(entries, 1):
        where = f"rule {number}"
        context = _context(entry, where, values, weights)
        paths = entry.get("paths")
        if (
            not isinstance(paths, list)
            or not paths
            or not all(isinstance(p, str) and p for p in paths)
        ):
            raise RulesError(f"{where}: 'paths' must be a list of patterns")
        rules.append((tuple(p.lower() for p in paths), context))

    return RiskRules(default, tuple(rules))


def load_rules(path: str | Path | None = None) -> RiskRules:
    """
    Load a rules file: the given one, else the one named by PQC_RISK_RULES,
    else the project default.
    """

    return _load(str(path or os.environ.get(RULES_ENV_VAR) or DEFAULT_RULES_FILE))


@lru_cache(maxsize=8)
def _load(path: str) -> RiskRules:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return parse_rules(data)
    except (OSError, UnicodeDecodeError) as error:
        raise RulesError(f"cannot read rules file {path}: {error}") from None
    except yaml.YAMLError as error:
        raise RulesError(f"{path} is not valid YAML: {error}") from None
    except RulesError as error:
        raise RulesError(f"{path}: {error}") from None
