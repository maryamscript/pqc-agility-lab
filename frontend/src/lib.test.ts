import { describe, expect, it } from "vitest";
import {
  aggregate, buildSchedule, guessLanguage, keyLabel, languageOf, migratedCount, migratedKeys, mosca,
  plural, rankComponents, verdict, vulnerableOf, yearsNeeded, usageText
} from "./lib";
import { SCANNER_EXAMPLES } from "./demoProject";
import type { Component, FileScan, Level } from "./types";

function comp(file: string, line: number, score: number, level: Level = "CRITICAL"): Component {
  return {
    file, line, column: 0, primitive: "RSA", library: "x", key_size: 2048, curve: null,
    quantum_vulnerable: true, evidence: "e", risk: { score, level },
  };
}

function fileScan(path: string, components: Component[], mode = "PQC_HYBRID"): FileScan {
  return {
    file: { path, language: "python", text: "" },
    ms: 5,
    response: {
      status: "success",
      cbom: { summary: { total_findings: components.length, quantum_vulnerable: components.length }, components },
      policy: { crypto_mode: mode },
      policy_yaml: `crypto_mode: ${mode}\n`,
    },
  };
}

describe("labels", () => {
  it("describes keys", () => {
    expect(keyLabel({ primitive: "RSA", key_size: 2048, curve: null })).toBe("RSA 2048-bit");
    expect(keyLabel({ primitive: "ECC", key_size: null, curve: "SECP256R1" })).toBe("ECC SECP256R1");
    expect(keyLabel({ primitive: "RSA", key_size: null, curve: null })).toBe("RSA, size unknown");
  });
  it("detects language from the file name", () => {
    expect(languageOf("a/b.py")).toBe("python");
    expect(languageOf("tls_setup.cpp")).toBe("cpp");
    expect(languageOf("x.HPP")).toBe("cpp");
  });
});

describe("rankComponents", () => {
  it("puts the highest score first and keeps scan order for ties", () => {
    const ranked = rankComponents([comp("a", 1, 25), comp("b", 2, 35), comp("c", 3, 35), comp("d", 4, 30)]);
    expect(ranked.map((c) => c.file)).toEqual(["b", "c", "d", "a"]);
  });
  it("does not change the input", () => {
    const input = [comp("a", 1, 1), comp("b", 2, 9)];
    rankComponents(input);
    expect(input[0].file).toBe("a");
  });
});

describe("aggregate", () => {
  it("collects findings, counts files, and picks the hybrid policy", () => {
    const result = aggregate([
      fileScan("a.py", [comp("a.py", 1, 35), comp("a.py", 2, 30)]),
      fileScan("b.py", [], "CLASSICAL"),
    ]);
    expect(result.components).toHaveLength(2);
    expect(result.filesWithFindings).toBe(1);
    expect(result.mode).toBe("PQC_HYBRID");
    expect(result.policyYaml).toContain("PQC_HYBRID");
    expect(result.totalMs).toBe(10);
  });
  it("falls back to CLASSICAL when nothing is vulnerable", () => {
    const result = aggregate([fileScan("a.py", [], "CLASSICAL")]);
    expect(result.mode).toBe("CLASSICAL");
    expect(result.components).toHaveLength(0);
  });
  it("ignores components that are not quantum-vulnerable", () => {
    const safe = { ...comp("a.py", 1, 2), quantum_vulnerable: false };
    expect(aggregate([fileScan("a.py", [safe])]).components).toHaveLength(0);
  });
});

describe("migration schedule", () => {
  const items = Array.from({ length: 7 }, (_, i) => comp("f.py", i + 1, 35 - i));

  it("rounds years up", () => {
    expect(yearsNeeded(10, 2)).toBe(5);
    expect(yearsNeeded(7, 2)).toBe(4);
    expect(yearsNeeded(0, 2)).toBe(0);
  });
  it("covers every key exactly once, whole-number rate", () => {
    const plan = buildSchedule(items, 2);
    expect(plan).toHaveLength(4);
    expect(plan.flatMap((y) => y.migrated)).toHaveLength(7);
    expect(plan.at(-1)?.remaining).toBe(0);
  });
  it("covers every key exactly once, fractional rate (the case that used to lose a key)", () => {
    for (const rate of [0.5, 1.5, 2.5, 3.5]) {
      const plan = buildSchedule(items, rate);
      expect(plan).toHaveLength(yearsNeeded(7, rate));
      expect(plan.flatMap((y) => y.migrated).map((c) => c.line).sort()).toEqual([1, 2, 3, 4, 5, 6, 7]);
      expect(plan.at(-1)?.remaining).toBe(0);
    }
  });
  it("migrates the highest risk first", () => {
    const scores = buildSchedule(items, 3).flatMap((y) => y.migrated.map((c) => c.risk.score));
    expect(scores).toEqual([...scores].sort((a, b) => b - a));
  });
  it("counts migrated keys by year", () => {
    expect(migratedCount(7, 2.5, 1)).toBe(2);
    expect(migratedCount(7, 2.5, 2)).toBe(5);
    expect(migratedCount(7, 2.5, 3)).toBe(7);
    expect(migratedCount(7, 2.5, 99)).toBe(7);
    expect(migratedCount(7, 2, 0)).toBe(0);
  });
  it("lists which keys are migrated at a given year", () => {
    const keys = migratedKeys(items, 2, 1);
    expect(keys.size).toBe(2);
    expect(keys.has("f.py:1:0")).toBe(true); // highest score
    expect(keys.has("f.py:7:0")).toBe(false);
  });
});

describe("mosca", () => {
  it("is at risk when X + Y > Z", () => {
    const a = mosca(10, 8, 15);
    expect(a.at_risk).toBe(true);
    expect(a.exposure_years).toBe(3);
    expect(a.slack_years).toBe(-3);
  });
  it("is not at risk on the boundary", () => {
    const a = mosca(10, 5, 15);
    expect(a.at_risk).toBe(false);
    expect(a.slack_years).toBe(0);
  });
  it("agrees with the hand-computed scenarios used by the system simulation", () => {
    // (vulnerable components, per year, X, Z): Y = ceil(n / rate)
    for (const [n, rate, x, z] of [[10, 2, 10, 15], [10, 2, 10, 14], [3, 1, 5, 20], [0, 2, 30, 5], [7, 2.5, 8, 12]]) {
      const y = yearsNeeded(n, rate);
      const a = mosca(x, y, z);
      expect(a.at_risk).toBe(x + y > z);
      expect(a.exposure_years).toBe(Math.max(0, x + y - z));
    }
  });
});

describe("vulnerableOf", () => {
  it("keeps only vulnerable findings and tags them with the file", () => {
    const safe = { ...comp("x", 1, 2), quantum_vulnerable: false };
    const result = vulnerableOf([comp("", 3, 35), safe], "a/b.py");
    expect(result).toHaveLength(1);
    expect(result[0].file).toBe("a/b.py");
  });
});

describe("wording", () => {
  it("pluralises", () => {
    expect(plural(1, "year")).toBe("1 year");
    expect(plural(3, "year")).toBe("3 years");
    expect(plural(2.5, "year")).toBe("2.5 years");
  });
  it("explains the verdict in plain language", () => {
    expect(verdict(mosca(10, 5, 20), false)).toMatch(/Run the demo/);
    expect(verdict(mosca(10, 5, 20), false, "Scan first.")).toBe("Scan first.");
    expect(verdict(mosca(10, 8, 15), true)).toMatch(/Exposed for 3 years/);
    expect(verdict(mosca(10, 5, 15), true)).toMatch(/Just in time/);
    expect(verdict(mosca(10, 2, 20), true)).toMatch(/Safe with 8 years to spare/);
  });
});

describe("finding labels", () => {
  it("does not invent an algorithm the code does not show", () => {
    expect(keyLabel({ primitive: "UNKNOWN", key_size: null, curve: null })).toBe("Key of unknown type");
  });

  it("writes the usage in plain words", () => {
    expect(usageText({ usage: "key_loading" })).toBe("key loading");
  });
});

describe("guessing the language of pasted code", () => {
  it("recognises every built-in example", () => {
    for (const example of SCANNER_EXAMPLES) expect(guessLanguage(example.text)).toBe(example.language);
  });
  it("recognises short snippets", () => {
    expect(guessLanguage("RSA_generate_key_ex(rsa, 2048, e, 0);\n")).toBe("cpp");
    expect(guessLanguage("import rsa\n")).toBe("python");
    expect(guessLanguage("import os;\n")).toBe("python");
    expect(guessLanguage("def f(x):\n    return x\n")).toBe("python");
  });
  it("does not mistake ordinary Python for C++", () => {
    const key = "key = RSA.generate(2048)\n";
    for (const text of [
      key + 'config = {\n    "bits": 2048,\n}\n', "# include the public key in the reply\n" + key,
      key + "# pragma: no cover\n", 'import os, sys\nx = {\n  "a": 1,\n}\n', "k = RSA.generate(2048);\n",
      'def f(\n    a,\n    b,\n):\n    return {\n        "a": a,\n    }\n', "import rsa  # {\nx = {\n}\n",
    ]) expect(guessLanguage(text)).not.toBe("cpp");
  });
  it("answers quickly on a long file", () => {
    const start = performance.now();
    for (const line of ["return foo(x)\n", "a b c d e f g h\n", "x " .repeat(50) + "\n", "a", " ", "if x "])
      guessLanguage(line.repeat(100_000 / line.length));
    expect(performance.now() - start).toBeLessThan(1000);
  });
  it("stays quiet when it is not sure", () => {
    expect(guessLanguage("")).toBeNull();
    expect(guessLanguage("x = 1\n")).toBeNull();

  });
});
