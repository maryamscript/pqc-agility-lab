// Shapes of the data the backend returns. They mirror backend/app/risk/cbom.py
// and backend/app/routes/*.py.

export type Language = "python" | "cpp";
export type Level = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface Component {
  file: string;
  line: number;
  column: number;
  primitive: string; // "RSA" | "ECC" | "DH" | "DSA" | "UNKNOWN" (the code does not show it)
  library: string;
  key_size: number | null;
  curve: string | null;
  quantum_vulnerable: boolean;
  evidence: string;
  usage?: string; // "key_generation", "key_loading", "signing", ...
  risk: { score: number; level: Level };
}

export interface ScanResponse {
  status: string;
  language?: Language;
  filename?: string;
  cbom: {
    cbom_version?: string;
    generated_at?: string;
    summary: { total_findings: number; quantum_vulnerable: number };
    components: Component[];
  };
  policy: { crypto_mode: string };
  policy_yaml: string;
}

export interface Assessment {
  shelf_life_years: number;
  migration_years: number;
  years_to_crqc: number;
  years_required_for_safety: number;
  slack_years: number;
  at_risk: boolean;
  exposure_years: number;
}

export interface SimulationResponse {
  assessment: Assessment;
}

export interface Accuracy {
  tp: number;
  fp: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
}

export interface BenchmarkResponse {
  environment: { python: string; platform: string; processor: string };
  accuracy: {
    cases: number;
    by_scanner: Record<string, Accuracy>;
    known_limitations: { name: string; why: string; handled_correctly: boolean }[];
  };
  throughput: {
    scanner: string;
    keys: number;
    lines: number;
    median_ms: number;
    lines_per_second: number | null;
  }[];
  crypto?: Record<string, { median_ms?: number; runs?: number; skipped?: string }>;
}

export interface DemoFile {
  path: string;
  language: Language;
  text: string;
  note?: string;
}

export interface FileScan {
  file: DemoFile;
  response: ScanResponse;
  ms: number;
}

export interface ProjectScan {
  scans: FileScan[];
  components: Component[]; // vulnerable findings, every file
  filesWithFindings: number;
  mode: string; // PQC_HYBRID or CLASSICAL
  policyYaml: string;
  totalMs: number;
}
