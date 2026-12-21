const STAGES = [
  { name: "Source code", detail: "Python and C/C++" },
  { name: "Scanners", detail: "Find the keys" },
  { name: "Risk score", detail: "Rate each key" },
  { name: "CBOM", detail: "List what was found" },
  { name: "Policy", detail: "Say what to switch to" },
  { name: "C++ shim", detail: "Apply the policy" },
];

/** The processing pipeline, in order. */
export function Pipeline() {
  return (
    <ol className="pipeline" aria-label="Processing pipeline">
      {STAGES.map((stage) => (
        <li key={stage.name}>
          <strong>{stage.name}</strong>
          <span>{stage.detail}</span>
        </li>
      ))}
    </ol>
  );
}
