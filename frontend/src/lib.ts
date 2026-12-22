// Pure logic (no React, no network) so it can be unit-tested.

import type { Assessment, Component, FileScan, Language, Level, ProjectScan } from "./types";

export const LEVELS: Level[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

export function levelText(level: Level): string {
  return level.charAt(0) + level.slice(1).toLowerCase();
}

export function languageOf(path: string): "python" | "cpp" {
  return /\.(c|cc|cpp|cxx|h|hh|hpp|hxx)$/i.test(path) ? "cpp" : "python";
}

const PYTHON_SIGNS = [
  /^[ \t]*(from\s+[\w.]+\s+import|import\s+[\w.]+)\b/m,
  /^[ \t]*(async\s+)?def\s+\w+\s*\(/m,
  /^[ \t]*(class|if|elif|for|while|with|try|except)\b[^;{}\n]*:[ \t]*(#.*)?$/m,
  /^[ \t]*[\w.]+[ \t]*=[ \t]*\w+(\.\w+)+\(.*\)[ \t]*(#.*)?$/m,      // key = RSA.generate(2048)
];
const CPP_SIGNS = [
  /^[ \t]*#[ \t]*(include[ \t]*[<"]|(ifdef|ifndef|define)[ \t]+\w+)/m,
  /^[ \t]*[A-Z][A-Z0-9]*_\w+\(.*\)[ \t]*;/m,                          // RSA_generate_key_ex(...);
  /^[ \t]*(\w+[ \t]+)*\w+[ \t*&]*[ \t*&]\w+[ \t]*(=[^=].*;|\([^;\n]*\)[ \t]*\{)[ \t]*(\/\/.*)?$/m,  // int x = 1;  void f() {
];

/** The language pasted code is surely in, or null when it is not obvious. */
export function guessLanguage(source: string): Language | null {
  const python = PYTHON_SIGNS.some((sign) => sign.test(source));
  const cpp = CPP_SIGNS.some((sign) => sign.test(source));
  return python === cpp ? null : python ? "python" : "cpp";
}

/** Short description of a key: "RSA 2048-bit", "ECC SECP256R1", "RSA, size unknown". */
export function keyLabel(c: Pick<Component, "primitive" | "key_size" | "curve">): string {
  if (c.primitive === "UNKNOWN") return "Key of unknown type";
  if (c.key_size) return `${c.primitive} ${c.key_size}-bit`;
  if (c.curve) return `${c.primitive} ${c.curve}`;
  return `${c.primitive}, size unknown`;
}

/** What the code does with the key: "key_generation" becomes "key generation". */
export function usageText(c: Pick<Component, "usage">): string {
  return (c.usage ?? "key_generation").replace(/_/g, " ");
}

export function componentKey(c: Pick<Component, "file" | "line" | "column">): string {
  return `${c.file}:${c.line}:${c.column}`;
}

/** Highest risk first. Ties keep scan order, so the result is deterministic. */
export function rankComponents(components: Component[]): Component[] {
  return components
    .map((component, index) => ({ component, index }))
    .sort((a, b) => b.component.risk.score - a.component.risk.score || a.index - b.index)
    .map((entry) => entry.component);
}

/** Combine per-file scan responses into one project view. */
export function aggregate(scans: FileScan[]): ProjectScan {
  const components: Component[] = [];
  let filesWithFindings = 0;

  for (const scan of scans) {
    const vulnerable = scan.response.cbom.components
      .filter((c) => c.quantum_vulnerable)
      .map((c) => ({ ...c, file: scan.file.path }));
    if (vulnerable.length > 0) filesWithFindings += 1;
    components.push(...vulnerable);
  }

  // Every file gets the same policy text for the same mode, so any file with a
  // matching mode can supply the YAML.
  const mode = components.length > 0 ? "PQC_HYBRID" : "CLASSICAL";
  const source = scans.find((s) => s.response.policy.crypto_mode === mode) ?? scans[0];

  return {
    scans,
    components,
    filesWithFindings,
    mode,
    policyYaml: source?.response.policy_yaml ?? "",
    totalMs: scans.reduce((sum, s) => sum + s.ms, 0),
  };
}

/** Keys migrated by the end of a given year: floor(year * perYear), capped at the total. */
export function migratedCount(total: number, perYear: number, year: number): number {
  if (total <= 0 || perYear <= 0 || year <= 0) return 0;
  return Math.min(total, Math.floor(year * perYear + 1e-9));
}

/** Years needed to replace every key at a steady rate. */
export function yearsNeeded(total: number, perYear: number): number {
  if (total <= 0 || perYear <= 0) return 0;
  return Math.ceil(total / perYear - 1e-9);
}

export interface PlanYear {
  year: number;
  migrated: Component[];
  remaining: number;
}

/**
 * Year-by-year plan: the highest-risk keys go first. Works for fractional
 * rates too (2.5 keys a year means 2, then 5, then 7 keys done in total).
 */
export function buildSchedule(components: Component[], perYear: number): PlanYear[] {
  const ranked = rankComponents(components);
  const years = yearsNeeded(ranked.length, perYear);
  const plan: PlanYear[] = [];
  let done = 0;

  for (let year = 1; year <= years; year += 1) {
    const target = migratedCount(ranked.length, perYear, year);
    plan.push({ year, migrated: ranked.slice(done, target), remaining: ranked.length - target });
    done = target;
  }
  return plan;
}

/** Set of "file:line:column" keys already migrated after `year` years of the plan. */
export function migratedKeys(components: Component[], perYear: number, year: number): Set<string> {
  const ranked = rankComponents(components);
  const count = migratedCount(ranked.length, perYear, year);
  return new Set(ranked.slice(0, count).map(componentKey));
}

/** Mosca's inequality: at risk when shelf life + migration time exceeds the years until a quantum computer. */
export function mosca(shelfLife: number, migrationYears: number, yearsToCrqc: number): Assessment {
  const required = shelfLife + migrationYears;
  return {
    shelf_life_years: shelfLife,
    migration_years: migrationYears,
    years_to_crqc: yearsToCrqc,
    years_required_for_safety: round2(required),
    slack_years: round2(yearsToCrqc - required),
    at_risk: required > yearsToCrqc,
    exposure_years: round2(Math.max(0, required - yearsToCrqc)),
  };
}

export function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

/** Plain-language verdict for the timeline. */
export function verdict(
  a: Assessment,
  scanned: boolean,
  idle = "Run the demo to count the keys you would have to replace.",
): string {
  if (!scanned) {
    return idle;
  }
  if (a.at_risk) {
    return `Exposed for ${plural(a.exposure_years, "year")}: the data would still matter after quantum computers can read it.`;
  }
  if (a.slack_years === 0) {
    return "Just in time: migration ends in the same year quantum computers arrive.";
  }
  return `Safe with ${plural(a.slack_years, "year")} to spare: migration finishes before quantum computers arrive.`;
}

export function plural(n: number, word: string): string {
  const text = Number.isInteger(n) ? String(n) : String(round2(n));
  return `${text} ${word}${n === 1 ? "" : "s"}`;
}

/** Download text as a file from the browser. */
export function download(filename: string, text: string, type = "text/plain") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

/** Quantum-vulnerable findings of one scan, tagged with the file they came from. */
export function vulnerableOf(components: Component[], file: string): Component[] {
  return components.filter((c) => c.quantum_vulnerable).map((c) => ({ ...c, file }));
}
