import { useEffect, useState } from "react";

// ---------------------------------------------------------------- types
type Language = "python" | "cpp";
type Level = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

interface Component {
  file: string;
  line: number;
  primitive: string;
  library: string;
  key_size: number | null;
  curve: string | null;
  evidence: string;
  risk: { score: number; level: Level };
}

interface CbomResponse {
  cbom: {
    summary: { total_findings: number; quantum_vulnerable: number };
    components: Component[];
  };
  policy: { crypto_mode: string };
  policy_yaml: string;
}

interface SimulationResponse {
  assessment: {
    at_risk: boolean;
    slack_years: number;
    exposure_years: number;
    years_required_for_safety: number;
    migration_years: number;
  };
  migration_plan: {
    vulnerable_components: number;
    years_needed: number;
    schedule: {
      year: number;
      migrated: { line: number; primitive: string; risk_level: Level }[];
      remaining_components: number;
      remaining_risk_score: number;
    }[];
  };
}

// ------------------------------------------------------------- examples
const EXAMPLES: Record<Language, string> = {
  python: `from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives.asymmetric import ec

signing_key = RSA.generate(2048)

session_key = ec.generate_private_key(
    ec.SECP256R1()
)
`,
  cpp: `#include <openssl/evp.h>

EVP_PKEY *make_identity_key() {
    return EVP_RSA_gen(3072);
}

EVP_PKEY_CTX *start_key_agreement() {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
}
`,
};

const MAX_SCORE = 40; // top of the risk bar

// -------------------------------------------------------------- helpers
async function post<T>(path: string, body: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error(
      "Can't reach the backend. Start it from the backend folder with: uvicorn app.main:app --reload"
    );
  }

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    if (typeof data.detail === "string") throw new Error(data.detail);
    throw new Error("The backend rejected this input. Check the code and the numbers you entered.");
  }
  return data as T;
}

function detail(c: Component): string {
  if (c.key_size) return `${c.key_size}-bit`;
  if (c.curve) return c.curve;
  return "size unknown";
}

// ------------------------------------------------------------------ app
export default function App() {
  const [language, setLanguage] = useState<Language>("python");
  const [source, setSource] = useState(EXAMPLES.python);
  const [result, setResult] = useState<CbomResponse | null>(null);
  const [simulation, setSimulation] = useState<SimulationResponse | null>(null);
  const [tab, setTab] = useState<"findings" | "policy">("findings");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [online, setOnline] = useState<boolean | null>(null);

  const [shelfLife, setShelfLife] = useState(10);
  const [yearsToCrqc, setYearsToCrqc] = useState(15);
  const [perYear, setPerYear] = useState(2);

  useEffect(() => {
    fetch("/api/health")
      .then((r) => setOnline(r.ok))
      .catch(() => setOnline(false));
  }, []);

  function chooseLanguage(next: Language) {
    // Swap the example only if the user has not edited the current one.
    if (source === EXAMPLES[language]) setSource(EXAMPLES[next]);
    setLanguage(next);
    setResult(null);
    setSimulation(null);
    setError(null);
  }

  async function scan() {
    setBusy(true);
    setError(null);
    try {
      const filename = language === "python" ? "input.py" : "input.cpp";
      const data = await post<CbomResponse>("/scan", {
        source_code: source,
        language,
        filename,
      });
      setResult(data);
      setSimulation(null);
      setTab("findings");
    } catch (e) {
      setResult(null);
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function simulate() {
    setBusy(true);
    setError(null);
    try {
      setSimulation(
        await post<SimulationResponse>("/simulation", {
          source_code: source,
          language,
          shelf_life_years: shelfLife,
          years_to_crqc: yearsToCrqc,
          components_per_year: perYear,
        })
      );
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="page">
      <header className="top">
        <h1>PQC Agility Lab</h1>
        <p className="status" role="status">
          <span className={`dot ${online === null ? "" : online ? "up" : "down"}`} />
          {online === null ? "Checking backend" : online ? "Backend online" : "Backend offline"}
        </p>
      </header>

      <main className="workspace">
        {/* ------------------------------------------------ input side */}
        <section className="input" aria-label="Source code">
          <div className="row">
            <div className="segment" role="group" aria-label="Language">
              {(["python", "cpp"] as Language[]).map((l) => (
                <button
                  key={l}
                  className={l === language ? "on" : ""}
                  aria-pressed={l === language}
                  onClick={() => chooseLanguage(l)}
                >
                  {l === "python" ? "Python" : "C / C++"}
                </button>
              ))}
            </div>
            <button className="primary" onClick={scan} disabled={busy || !source.trim()}>
              {busy ? "Scanning" : "Scan code"}
            </button>
          </div>

          <label htmlFor="code" className="hidden">
            Code to scan
          </label>
          <textarea
            id="code"
            spellCheck={false}
            value={source}
            onChange={(e) => setSource(e.target.value)}
          />
          <p className="hint">
            The scanner reads the code as text. It never runs it.
          </p>
        </section>

        {/* ----------------------------------------------- result side */}
        <section className="output" aria-label="Results" aria-live="polite">
          {error && <p className="error">{error}</p>}

          {!result && !error && (
            <p className="empty">
              Paste code on the left and choose Scan code. Every RSA and elliptic-curve key it
              creates is listed here with a risk score.
            </p>
          )}

          {result && (
            <>
              <p className="summary">
                <strong>{result.cbom.summary.quantum_vulnerable}</strong> of{" "}
                {result.cbom.summary.total_findings} findings are quantum-vulnerable. Policy mode:{" "}
                <strong>{result.policy.crypto_mode}</strong>
              </p>

              <div className="tabs" role="tablist">
                <button role="tab" aria-selected={tab === "findings"} onClick={() => setTab("findings")}>
                  Findings
                </button>
                <button role="tab" aria-selected={tab === "policy"} onClick={() => setTab("policy")}>
                  Policy file
                </button>
              </div>

              {tab === "findings" && (
                <>
                  {result.cbom.components.length === 0 ? (
                    <p className="empty">No RSA or elliptic-curve key generation found.</p>
                  ) : (
                    <ul className="findings">
                      {result.cbom.components.map((c, i) => (
                        <li key={i} className={`lvl-${c.risk.level.toLowerCase()}`}>
                          <div className="line">
                            <span className="what">
                              {c.primitive} <span className="muted">{detail(c)}</span>
                            </span>
                            <span className="where">line {c.line}</span>
                          </div>
                          <div className="bar" aria-hidden="true">
                            <span style={{ width: `${Math.min(100, (c.risk.score / MAX_SCORE) * 100)}%` }} />
                          </div>
                          <div className="line small">
                            <span>
                              {c.risk.level.charAt(0) + c.risk.level.slice(1).toLowerCase()} risk, score{" "}
                              {c.risk.score}
                            </span>
                            <span className="muted">
                              {c.library}: {c.evidence}
                            </span>
                          </div>
                        </li>
                      ))}
                    </ul>
                  )}
                </>
              )}

              {tab === "policy" && <pre className="yaml">{result.policy_yaml}</pre>}

              {/* --------------------------------------- migration timing */}
              <div className="sim">
                <h2>How long until you are exposed?</h2>
                <p className="hint">
                  Data recorded today can be decrypted later by a quantum computer. You are at risk if
                  the years the data must stay secret plus your migration time exceed the years until
                  such a computer exists. That last number is your assumption, not a forecast.
                </p>
                <div className="fields">
                  <label>
                    Data must stay secret (years)
                    <input type="number" min={0} max={100} value={shelfLife}
                      onChange={(e) => setShelfLife(Number(e.target.value))} />
                  </label>
                  <label>
                    Years until a quantum computer can break RSA/ECC
                    <input type="number" min={0} max={100} value={yearsToCrqc}
                      onChange={(e) => setYearsToCrqc(Number(e.target.value))} />
                  </label>
                  <label>
                    Keys you can migrate per year
                    <input type="number" min={1} max={1000} value={perYear}
                      onChange={(e) => setPerYear(Math.max(1, Number(e.target.value)))} />
                  </label>
                </div>
                <button onClick={simulate} disabled={busy}>
                  Check exposure
                </button>

                {simulation && (
                  <div className={`verdict ${simulation.assessment.at_risk ? "bad" : "good"}`}>
                    {simulation.assessment.at_risk
                      ? `At risk. You need ${simulation.assessment.years_required_for_safety} years but have ${yearsToCrqc}, so data is exposed for about ${simulation.assessment.exposure_years} years.`
                      : `Not at risk under these numbers. Migration takes ${simulation.assessment.migration_years} years and you have ${simulation.assessment.slack_years} years to spare.`}
                    {simulation.migration_plan.schedule.length > 0 && (
                      <ol>
                        {simulation.migration_plan.schedule.map((s) => (
                          <li key={s.year}>
                            Year {s.year}: migrate {s.migrated.map((m) => `${m.primitive} (line ${m.line})`).join(", ")}
                            {s.remaining_components === 0 ? ". All done." : `. ${s.remaining_components} left.`}
                          </li>
                        ))}
                      </ol>
                    )}
                  </div>
                )}
              </div>
            </>
          )}
        </section>
      </main>
    </div>
  );
}
