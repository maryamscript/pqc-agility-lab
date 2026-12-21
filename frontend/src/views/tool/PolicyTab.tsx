import { download } from "../../lib";
import { hrefFor } from "../../routes";
import { useShared } from "../../state";
import { CopyButton } from "../../components/CopyButton";

const SHIM_COMMANDS = `docker compose build
docker compose run --rm demo`;

const FIELDS: [string, string][] = [
  ["crypto_mode", "PQC_HYBRID uses a classical and a post-quantum algorithm together. CLASSICAL means no vulnerable keys were found."],
  ["pqc.algorithm", "ML-KEM-768, the NIST standard for establishing keys."],
  ["classical.enabled", "Keeps the classical algorithm too, so the result holds if either one is safe."],
  ["classical.fallback", "false means it never quietly falls back to classical only."],
  ["policy", "Advice per algorithm for people and tools. The shim ignores it."],
];

export default function PolicyTab() {
  const { scan } = useShared();

  if (!scan) {
    return (
      <div className="empty tab-empty">
        <h2>No policy yet</h2>
        <p>The policy is written from a scan. Scan some code first.</p>
        <a className="primary" href={hrefFor("tool", "scan")}>Scan code</a>
      </div>
    );
  }

  const { response } = scan;

  return (
    <div className="policy-page">
      <p className="sub first">
        {response.policy.crypto_mode === "PQC_HYBRID"
          ? "Your scan found vulnerable keys, so the policy asks for hybrid mode."
          : "Your scan found no vulnerable keys, so the policy stays classical."}{" "}
        Based on your latest scan ({scan.filename}).
      </p>

      <div className="policy-layout flush">
        <div>
          <div className="actions end">
            <CopyButton text={response.policy_yaml} label="Copy policy" />
            <button className="quiet" onClick={() => download("config.yaml", response.policy_yaml, "text/yaml")}>Download config.yaml</button>
          </div>
          <pre className="yaml" aria-label="Generated policy file">{response.policy_yaml}</pre>
        </div>

        <div>
          <h2 className="small-title">What each line means</h2>
          <dl className="fields">
            {FIELDS.map(([name, text]) => (
              <div key={name}>
                <dt><code>{name}</code></dt>
                <dd>{text}</dd>
              </div>
            ))}
          </dl>

          <h2 className="small-title">Try it on the C++ shim</h2>
          <p className="sub first">
            The shim reads this file and picks the algorithm. It runs outside the browser. Save the policy as
            examples/config.yaml, then run this in the project folder with Docker Desktop open:
          </p>
          <pre className="cmd">{SHIM_COMMANDS}</pre>
          <CopyButton text={SHIM_COMMANDS} label="Copy commands" />
          <p className="note">The shim uses ML-KEM-768 from OpenSSL. It is a student prototype and has not been security reviewed.</p>
        </div>
      </div>
    </div>
  );
}
