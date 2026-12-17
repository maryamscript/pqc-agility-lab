// Typed calls to the backend. The dev server forwards /api/* to FastAPI.

import { languageOf } from "./lib";
import type {
  BenchmarkResponse, DemoFile, Engine, FileScan, Language, ScanResponse, SimulationResponse,
} from "./types";

export class ApiError extends Error {
  status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.status = status;
  }
}

export const START_BACKEND_HINT =
  "Can't reach the backend. Open a terminal in the backend folder and run: uvicorn app.main:app --reload";

async function request<T>(method: string, path: string, body?: unknown): Promise<{ data: T; ms: number }> {
  const started = performance.now();
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method,
      headers: body === undefined ? undefined : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(START_BACKEND_HINT);
  }

  const text = await response.text();
  let payload: unknown = null;
  try {
    payload = text ? JSON.parse(text) : null;
  } catch {
    payload = null;
  }

  if (!response.ok) {
    // The dev proxy answers with an empty error when nothing is listening on port 8000.
    if (response.status >= 500 && text.trim() === "") {
      throw new ApiError(START_BACKEND_HINT, response.status);
    }
    if (response.status >= 500 && payload === null) {
      throw new ApiError("The backend hit an internal error. Check the backend terminal for details.", response.status);
    }
    throw new ApiError(describeError(payload), response.status);
  }
  return { data: payload as T, ms: performance.now() - started };
}

/** Turn FastAPI error bodies into one readable sentence. */
function describeError(payload: unknown): string {
  const detail = (payload as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length > 0) {
    const first = detail[0] as { loc?: unknown[]; msg?: string };
    const where = (first.loc ?? []).filter((p) => p !== "body").join(".");
    return `The backend rejected the input${where ? ` (${where})` : ""}: ${first.msg ?? "invalid value"}.`;
  }
  return "The backend rejected this input.";
}

export async function health(): Promise<boolean> {
  try {
    const { data } = await request<{ status: string }>("GET", "/health");
    return data.status === "ok";
  } catch {
    return false;
  }
}

export interface ScanOptions {
  source: string;
  language: Language;
  filename: string;
  engine: Engine;
  dataValue?: number;
  exposureWeight?: number;
}

/**
 * Extended engine: POST /cbom (more C/C++ calls, adjustable risk inputs).
 * Basic engine:    POST /scan (the original endpoint, default risk inputs).
 */
export async function scan(options: ScanOptions): Promise<{ response: ScanResponse; ms: number }> {
  const body: Record<string, unknown> = {
    source_code: options.source,
    language: options.language,
    filename: options.filename,
  };
  if (options.engine === "extended") {
    if (options.dataValue !== undefined) body.data_value = options.dataValue;
    if (options.exposureWeight !== undefined) body.exposure_weight = options.exposureWeight;
  }
  const { data, ms } = await request<ScanResponse>("POST", options.engine === "extended" ? "/cbom" : "/scan", body);
  return { response: data, ms };
}

export async function scanProject(
  files: DemoFile[],
  engine: Engine,
  dataValue: number,
): Promise<FileScan[]> {
  return Promise.all(
    files.map(async (file) => {
      const { response, ms } = await scan({
        source: file.text,
        language: file.language ?? languageOf(file.path),
        filename: file.path,
        engine,
        dataValue,
      });
      return { file, response, ms };
    }),
  );
}

export async function simulate(params: {
  vulnerableComponents: number;
  componentsPerYear: number;
  shelfLifeYears: number;
  yearsToCrqc: number;
}): Promise<SimulationResponse> {
  const { data } = await request<SimulationResponse>("POST", "/simulation", {
    vulnerable_components: params.vulnerableComponents,
    components_per_year: params.componentsPerYear,
    shelf_life_years: params.shelfLifeYears,
    years_to_crqc: params.yearsToCrqc,
  });
  return data;
}

export async function benchmark(includeCrypto: boolean): Promise<{ result: BenchmarkResponse; ms: number }> {
  const { data, ms } = await request<BenchmarkResponse>(
    "GET",
    `/benchmark?repeats=3&include_crypto=${includeCrypto}`,
  );
  return { result: data, ms };
}
