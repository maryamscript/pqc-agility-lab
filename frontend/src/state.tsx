// State shared between pages: the latest scan (so the planner and the policy
// page can use it) and the latest benchmark (so it is not re-run on every visit).

import { createContext, useContext, useMemo, useState, type ReactNode } from "react";
import type { BenchmarkResponse, Engine, Language, ScanResponse } from "./types";

export interface ScanRecord {
  response: ScanResponse;
  ms: number;
  engine: Engine;
  language: Language;
  filename: string;
}

export interface BenchmarkRecord {
  result: BenchmarkResponse;
  ms: number;
}

interface Shared {
  scan: ScanRecord | null;
  setScan: (record: ScanRecord | null) => void;
  benchmark: BenchmarkRecord | null;
  setBenchmark: (record: BenchmarkRecord | null) => void;
}

const SharedContext = createContext<Shared | null>(null);

export function SharedProvider({ children }: { children: ReactNode }) {
  const [scan, setScan] = useState<ScanRecord | null>(null);
  const [benchmark, setBenchmark] = useState<BenchmarkRecord | null>(null);
  const value = useMemo(() => ({ scan, setScan, benchmark, setBenchmark }), [scan, benchmark]);
  return <SharedContext.Provider value={value}>{children}</SharedContext.Provider>;
}

export function useShared(): Shared {
  const value = useContext(SharedContext);
  if (!value) throw new Error("useShared must be used inside SharedProvider");
  return value;
}
