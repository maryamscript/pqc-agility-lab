import { useEffect, useState } from "react";
import { BenchmarkPanel } from "../components/BenchmarkPanel";
import BuiltSection from "./showcase/BuiltSection";
import DemoSection from "./showcase/DemoSection";

const SECTIONS = [
  { id: "guided-demo", label: "Guided demo" },
  { id: "results", label: "Results" },
  { id: "how-it-is-built", label: "How it is built" },
];

export default function ShowcaseView() {
  const [active, setActive] = useState(SECTIONS[0].id);

  // The current section is the last one whose top has passed a line 30% down the screen.
  useEffect(() => {
    const update = () => {
      const atBottom = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
      let current = SECTIONS[0].id;
      for (const section of SECTIONS) {
        const el = document.getElementById(section.id);
        if (el && el.getBoundingClientRect().top <= window.innerHeight * 0.3) current = section.id;
      }
      setActive(atBottom ? SECTIONS[SECTIONS.length - 1].id : current);
    };
    update();
    window.addEventListener("scroll", update, { passive: true });
    window.addEventListener("resize", update);
    return () => {
      window.removeEventListener("scroll", update);
      window.removeEventListener("resize", update);
    };
  }, []);

  function go(id: string) {
    document.getElementById(id)?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  return (
    <div className="showcase">
      <header className="page-head showcase-head">
        <h1 className="page-title">See it work</h1>
        <p className="sub first">A guided demo, the measured results, and how the pieces fit.</p>
      </header>

      <nav className="section-nav" aria-label="Sections on this page">
        {SECTIONS.map((s) => (
          <button key={s.id} onClick={() => go(s.id)} aria-current={active === s.id ? "true" : undefined}>{s.label}</button>
        ))}
      </nav>

      <section id="guided-demo" className="show-section" aria-labelledby="h-demo">
        <h2 id="h-demo">Guided demo</h2>
        <DemoSection />
      </section>

      <section id="results" className="show-section" aria-labelledby="h-results">
        <h2 id="h-results">Results</h2>
        <p className="sub first">How accurate and how fast are the scanners? These checks run on your own backend.</p>
        <BenchmarkPanel />
      </section>

      <section id="how-it-is-built" className="show-section" aria-labelledby="h-built">
        <h2 id="h-built">How it is built</h2>
        <BuiltSection />
      </section>
    </div>
  );
}
