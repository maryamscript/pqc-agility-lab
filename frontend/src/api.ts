// Typed calls to the backend. The dev server forwards /api/* to FastAPI.

import { languageOf } from "./lib";
import type {
  BenchmarkResponse, DemoFile, FileScan, Language, ScanResponse, SimulationResponse,
} from "./types";

export class ApiError extends Error {
  status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.status = status;
  }
}

export const BACKEND_LOST = "backend-lost";

export const START_BACKEND_HINT =
  "Can't reach the backend. Open a terminal in the backend folder and run: .\\.venv\\Scripts\\python.exe -m uvicorn app.main:app (on Mac or Linux: .venv/bin/python -m uvicorn app.main:app)";

/** Also tells the page header, so its status light changes at once. */
function unreachable(status?: number): ApiError {
  window.dispatchEvent(new Event(BACKEND_LOST));
  return new ApiError(START_BACKEND_HINT, status);
}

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
    throw unreachable();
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
      throw unreachable(response.status);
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
  dataValue?: number;
  exposureWeight?: number;
}

/** Scan one file. Risk inputs that are left out come from the backend's rules for that path. */
export async function scan(options: ScanOptions): Promise<{ response: ScanResponse; ms: number }> {
  const body: Record<string, unknown> = {
    source_code: options.source,
    language: options.language,
    filename: options.filename,
  };
  if (options.dataValue !== undefined) body.data_value = options.dataValue;
  if (options.exposureWeight !== undefined) body.exposure_weight = options.exposureWeight;
  const { data, ms } = await request<ScanResponse>("POST", "/cbom", body);
  return { response: data, ms };
}

export async function scanProject(
  files: DemoFile[],
  dataValue?: number,
): Promise<FileScan[]> {
  return Promise.all(
    files.map(async (file) => {
      const { response, ms } = await scan({
        source: file.text,
        language: file.language ?? languageOf(file.path),
        filename: file.path,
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
