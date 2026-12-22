import { useCallback, useEffect, useState } from "react";
import { BACKEND_LOST, health, START_BACKEND_HINT } from "./api";
import { NAV, hrefFor, parseHash, titleFor, type Route } from "./routes";
import { SharedProvider } from "./state";
import HomeView from "./views/HomeView";
import ShowcaseView from "./views/ShowcaseView";
import ToolView from "./views/ToolView";

const REPO = "https://github.com/maryamscript/pqc-agility-lab";

export default function App() {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));
  const [online, setOnline] = useState<boolean | null>(null);

  const check = useCallback(() => {
    health().then(setOnline);
  }, []);

  useEffect(() => {
    const onHash = () => setRoute(parseHash(window.location.hash));
    window.addEventListener("hashchange", onHash);
    const onLost = () => setOnline(false);
    window.addEventListener("focus", check);
    window.addEventListener(BACKEND_LOST, onLost);
    check();
    return () => {
      window.removeEventListener("hashchange", onHash);
      window.removeEventListener("focus", check);
      window.removeEventListener(BACKEND_LOST, onLost);
    };
  }, [check]);

  // Each page gets its own title and starts at the top.
  useEffect(() => {
    document.title = titleFor(route);
    window.scrollTo({ top: 0 });
  }, [route.page, route.tab]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <SharedProvider>
      <a className="skip" href="#content" onClick={(e) => { e.preventDefault(); document.getElementById("content")?.focus(); }}>
        Skip to content
      </a>

      <header className="top">
        <div className="wrap top-inner">
          <a className="brand" href={hrefFor("home")}>PQC Agility Lab</a>
          <nav aria-label="Main">
            {NAV.map((item) => (
              <a key={item.page} href={hrefFor(item.page)} aria-current={route.page === item.page ? "page" : undefined}>
                {item.label}
              </a>
            ))}
          </nav>
          <p className="status" role="status">
            <span className={`dot ${online === null ? "" : online ? "up" : "down"}`} aria-hidden="true" />
            {online === null ? "Checking backend" : online ? "Backend online" : "Backend offline"}
          </p>
        </div>
      </header>

      {online === false && route.page !== "home" && (
        <div className="offline" role="alert">
          <div className="wrap">
            <span>{START_BACKEND_HINT}</span>
            <button className="quiet" onClick={check}>Check again</button>
          </div>
        </div>
      )}

      <main id="content" className="wrap" tabIndex={-1}>
        {route.page === "home" && <HomeView />}
        {route.page === "tool" && <ToolView tab={route.tab} />}
        {route.page === "showcase" && <ShowcaseView />}
      </main>

      <footer className="foot">
        <div className="wrap foot-inner">
          <span>PQC Agility Lab, a senior project prototype</span>
          <a href={REPO} target="_blank" rel="noreferrer">Source code on GitHub</a>
        </div>
      </footer>
    </SharedProvider>
  );
}
