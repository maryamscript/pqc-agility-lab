import { useState } from "react";
import { benchmark } from "../api";
import { useShared } from "../state";

const NAMES: Record<string, string> = {
  python: "Python scanner",
  cpp_ast: "C/C++ scanner",
  cpp_extended: "C/C++ RegEx, nine patterns (old)",
  cpp_basic: "C/C++ RegEx, two patterns (old)",
};

function prettyName(raw: string): string {
  const text = raw.replace(/^py_/, "").replace(/_/g, " ").replace(/\brsa\b/g, "RSA");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Runs the backend benchmark and shows accuracy, speed and known blind spots. */
export function BenchmarkPanel() {
  const { benchmark: cached, setBenchmark } = useShared();
  const [includeCrypto, setIncludeCrypto] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      setBenchmark(await benchmark(includeCrypto));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const result = cached?.result;
  const sizes = result ? Array.from(new Set(result.throughput.map((r) => r.keys))) : [];
  const scanners = result ? Object.keys(result.accuracy.by_scanner) : [];

  return (
    <div>
      <div className="toolbar">
        <button className="primary" onClick={run} disabled={busy}>
          {busy ? "Running checks" : result ? "Run the checks again" : "Run the checks"}
        </button>
        <label className="check-row">
          <input type="checkbox" checked={includeCrypto} onChange={(e) => setIncludeCrypto(e.target.checked)} />
          Also time RSA and elliptic-curve key generation (a few seconds longer)
        </label>
      </div>

      {error && <p className="error" role="alert">{error}</p>}

      {result && (
        <div className="bench" aria-live="polite">
          <section>
            <h3>Accuracy</h3>
            <p className="sub">
              {result.accuracy.cases} labelled snippets. Precision is how many reported keys were real, recall is how many real keys were found.
            </p>
            <table>
              <thead>
                <tr><th>Scanner</th><th>Found</th><th>Missed</th><th>False alarms</th><th>Precision</th><th>Recall</th></tr>
              </thead>
              <tbody>
                {scanners.map((s) => {
                  const a = result.accuracy.by_scanner[s];
                  return (
                    <tr key={s}>
                      <th scope="row">{NAMES[s] ?? s}</th>
                      <td>{a.tp}</td><td>{a.fn}</td><td>{a.fp}</td>
                      <td>{a.precision.toFixed(2)}</td>
                      <td>{a.recall.toFixed(2)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <p className="note">
              The same team wrote the snippets and the scanners, so this is a regression check, not proof of real-world
              accuracy. The two old RegEx versions are kept only for comparison.
            </p>
          </section>

          <section>
            <h3>Speed</h3>
            <p className="sub">Median milliseconds to scan one file as it grows.</p>
            <table>
              <thead>
                <tr><th>Scanner</th>{sizes.map((k) => <th key={k}>{k.toLocaleString()} keys</th>)}</tr>
              </thead>
              <tbody>
                {scanners.map((s) => (
                  <tr key={s}>
                    <th scope="row">{NAMES[s] ?? s}</th>
                    {sizes.map((k) => {
                      const row = result.throughput.find((r) => r.scanner === s && r.keys === k);
                      return (
                        <td key={k}>
                          {row ? (
                            (row.median_ms < 1 ? row.median_ms.toFixed(2) : row.median_ms.toFixed(1))
                          ) : "-"}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </section>

          <section>
            <h3>What the scanners cannot see</h3>
            <ul className="limits">
              {result.accuracy.known_limitations.map((l) => (
                <li key={l.name}>
                  <strong>{prettyName(l.name)}.</strong> {l.why}{l.handled_correctly ? " (Now handled.)" : ""}
                </li>
              ))}
            </ul>
          </section>

          {result.crypto && (
            <section>
              <h3>Key generation time</h3>
              <table>
                <thead><tr><th>Operation</th><th>Median</th></tr></thead>
                <tbody>
                  {Object.entries(result.crypto).map(([name, v]) => (
                    <tr key={name}>
                      <th scope="row">{name}</th>
                      <td>{v.median_ms !== undefined ? `${v.median_ms} ms (${v.runs} runs)` : `Not measured: ${v.skipped}`}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}

          <p className="muted">Measured on {result.environment.platform}, Python {result.environment.python}.</p>
        </div>
      )}
    </div>
  );
}
