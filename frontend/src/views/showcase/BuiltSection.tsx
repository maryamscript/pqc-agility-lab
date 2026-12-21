import { Pipeline } from "../../components/Pipeline";

const REPO = "https://github.com/maryamscript/pqc-agility-lab";

const PARTS: [string, string][] = [
  ["Scanners", "One scanner reads Python and one reads C/C++. Both follow the code's structure instead of searching its text, and neither runs it."],
  ["Risk model and CBOM", "Each key is scored from its algorithm and the sensitivity of the data, then saved in a Cryptography Bill of Materials."],
  ["Migration planner", "You are at risk when the years data must stay secret plus the years to migrate exceed the years until quantum computers arrive (Mosca's inequality)."],
  ["Policy and C++ shim", "The policy says what to switch to. The shim reads it and uses a classical, hybrid or post-quantum algorithm to match."],
  ["Backend and website", "A FastAPI backend serves the scanners and planner. This website is a React app that calls it."],
];

const LINKS: [string, string][] = [
  ["Architecture", `${REPO}/blob/main/docs/architecture.md`],
  ["Design and risk model", `${REPO}/blob/main/docs/pqc-design.md`],
  ["Threat model", `${REPO}/blob/main/docs/threat-model.md`],
  ["Benchmarking", `${REPO}/blob/main/docs/benchmarking.md`],
];

export default function BuiltSection() {
  return (
    <div className="built">
      <Pipeline />
      <div className="parts">
        {PARTS.map(([name, text]) => (
          <div key={name}>
            <h3>{name}</h3>
            <p>{text}</p>
          </div>
        ))}
      </div>

      <div className="built-foot">
        <div>
          <h3>How it is tested</h3>
          <p>
            Automated tests cover the backend and this website. A separate simulation scans a sample project whose keys
            are known in advance and checks every result, then carries out the migration plan year by year.
          </p>
        </div>
        <div>
          <h3>Read more</h3>
          <ul className="links">
            {LINKS.map(([label, url]) => (
              <li key={label}><a href={url} target="_blank" rel="noreferrer">{label}</a></li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
