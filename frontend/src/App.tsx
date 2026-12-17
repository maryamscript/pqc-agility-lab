import { useCallback, useEffect, useState } from "react";
import { health, START_BACKEND_HINT } from "./api";
import BenchmarkView from "./views/BenchmarkView";
import DemoView from "./views/DemoView";
import ScannerView from "./views/ScannerView";

type Route = "demo" | "scanner" | "benchmark";

const ROUTES: { id: Route; label: string }[] = [
  { id: "demo", label: "Demo" },
  { id: "scanner", label: "Scan code" },
  { id: "benchmark", label: "Benchmark" },
];

function routeFromHash(): Route {
  const id = window.location.hash.replace(/^#\/?/, "");
  return ROUTES.some((r) => r.id === id) ? (id as Route) : "demo";
}

export default function App() {
  const [route, setRoute] = useState<Route>(routeFromHash());
  const [online, setOnline] = useState<boolean | null>(null);

  const check = useCallback(() => {
    health().then(setOnline);
  }, []);

  useEffect(() => {
    const onHash = () => setRoute(routeFromHash());
    window.addEventListener("hashchange", onHash);
    window.addEventListener("focus", check);
    check();
    return () => {
      window.removeEventListener("hashchange", onHash);
      window.removeEventListener("focus", check);
    };
  }, [check]);

  return (
    <>
      <header className="top">
        <div className="wrap top-inner">
          <a className="brand" href="#/demo">PQC Agility Lab</a>
          <nav aria-label="Main">
            {ROUTES.map((r) => (
              <a key={r.id} href={`#/${r.id}`} aria-current={route === r.id ? "page" : undefined}>{r.label}</a>
            ))}
          </nav>
          <p className="status" role="status">
            <span className={`dot ${online === null ? "" : online ? "up" : "down"}`} aria-hidden="true" />
            {online === null ? "Checking backend" : online ? "Backend online" : "Backend offline"}
          </p>
        </div>
      </header>

      {online === false && (
        <div className="offline" role="alert">
          <div className="wrap">
            <span>{START_BACKEND_HINT}</span>
            <button className="quiet" onClick={check}>Check again</button>
          </div>
        </div>
      )}

      <main className="wrap">
        {route === "demo" && <DemoView />}
        {route === "scanner" && <ScannerView />}
        {route === "benchmark" && <BenchmarkView />}
      </main>
    </>
  );
}
