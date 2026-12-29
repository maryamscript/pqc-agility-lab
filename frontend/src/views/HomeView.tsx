import { ExposureTimeline } from "../components/ExposureTimeline";
import { mosca, plural } from "../lib";
import { hrefFor } from "../routes";

// The picture on this page is an illustration with fixed numbers, not a scan result.
const EXAMPLE = { secret: 12, migration: 5, arrival: 15 };

const WHY = [
  {
    title: "Quantum computers break today's keys",
    text: "RSA and elliptic-curve keys protect most of the internet. A large quantum computer can break both.",
  },
  {
    title: "Stolen now, read later",
    text: "Attackers can record encrypted data today and decrypt it later, so long-lived secrets are already at risk.",
  },
  {
    title: "Keys are hard to find",
    text: "Large codebases create keys in many places, and replacing them takes years.",
  },
];

const STEPS = [
  { name: "Find", text: "Lists where your Python or C/C++ code creates, loads or uses keys that quantum computers can break.", link: "Scan code", to: hrefFor("tool", "scan") },
  { name: "Rank", text: "Scores each key by risk and records them in a CBOM, a list of the cryptography in use.", link: "See the scores", to: hrefFor("tool", "scan") },
  { name: "Plan", text: "Estimates how long migration takes and whether your data is exposed meanwhile.", link: "Plan a migration", to: hrefFor("tool", "plan") },
  { name: "Protect", text: "Writes a policy file that switches a C++ crypto layer to hybrid post-quantum algorithms.", link: "Get the policy", to: hrefFor("tool", "policy") },
];

export default function HomeView() {
  const a = mosca(EXAMPLE.secret, EXAMPLE.migration, EXAMPLE.arrival);

  return (
    <div className="home">
      <section className="home-hero">
        <div>
          <h1>Find the encryption quantum computers will break</h1>
          <p className="lead">
            PQC Agility Lab scans source code for RSA and elliptic-curve keys, ranks them by risk, and plans the move to
            post-quantum cryptography.
          </p>
          <div className="cta-row">
            <a className="primary big" href={hrefFor("tool", "scan")}>Try the tool</a>
            <a className="secondary big" href={hrefFor("showcase")}>See the showcase</a>
          </div>
        </div>

        <figure className="hero-visual">
          <ExposureTimeline a={a} scanned />
          <figcaption>
            Example, not a scan result. Data must stay secret for {plural(EXAMPLE.secret, "year")}, migration takes{" "}
            {EXAMPLE.migration}, and quantum computers arrive in year {EXAMPLE.arrival}. The data is exposed for{" "}
            {plural(a.exposure_years, "year")}.
          </figcaption>
        </figure>
      </section>

      <section className="home-section">
        <h2>Why it matters</h2>
        <div className="why">
          {WHY.map((item) => (
            <div key={item.title}>
              <h3>{item.title}</h3>
              <p>{item.text}</p>
            </div>
          ))}
        </div>
      </section>

      <section className="home-section">
        <h2>What it does</h2>
        <div className="do">
          {STEPS.map((step) => (
            <div key={step.name}>
              <h3>{step.name}</h3>
              <p>{step.text}</p>
              <a href={step.to}>{step.link}</a>
            </div>
          ))}
        </div>
      </section>

      <section className="home-section scope">
        <h2>Scope and limits</h2>
        <p>
          A student prototype. It knows the common crypto libraries but can miss keys, so a clean scan does not prove code is
          safe. The C++ layer uses ML-KEM-768 from OpenSSL, but it has not been security reviewed.
        </p>
      </section>

      <section className="cta-band">
        <div>
          <h2>Try it on your own code</h2>
          <p>Paste Python or C++ and see what it finds.</p>
        </div>
        <div className="cta-row">
          <a className="primary big" href={hrefFor("tool", "scan")}>Open the tool</a>
          <a className="secondary big" href={hrefFor("showcase")}>Watch the demo</a>
        </div>
      </section>
    </div>
  );
}
