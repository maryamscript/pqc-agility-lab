# Website

The front end for PQC Agility Lab. It has three pages.

| Page | What it is for |
|---|---|
| **Home** | Explains the project in plain words: the problem, the four things the tool does, and its limits. |
| **Tool** | The project's functions, in three tabs that share one scan: **Scan code** (findings and the CBOM), **Plan migration** (will the migration finish before quantum computers arrive?) and **Policy file** (what the C++ shim reads). |
| **Showcase** | Evidence that it works: a **guided demo** on a made-up company codebase, live **results** from the backend benchmark, and **how it is built**. |

## Run it

The backend and the website must both be running, in two terminals.

```bash
# terminal 1: the backend (from the repository root)
cd backend
source .venv/bin/activate          # Windows: .venv\Scripts\activate
uvicorn app.main:app --reload

# terminal 2: the website
cd frontend
npm install
npm run dev                        # http://localhost:5173
```

"Backend online" shows in the top right when they are connected. If the backend is not running, a banner on the
Tool and Showcase pages says so and gives the command to start it. The Home page needs no backend.

For a smoother presentation, build once and serve the built files:

```bash
npm run build
npm run preview                    # http://localhost:4173
```

Fonts are bundled, so the site looks the same without an internet connection.

## A three-minute presentation

1. **Home.** Read the headline. Point at the picture: the blue bar is how long data must stay secret, the red
   line is when quantum computers can break RSA and ECC.
2. **Showcase, Guided demo.** Click **Run the demo**. The verdict turns red: with these numbers the data is
   exposed for 2 years. Drag "Keys your team can replace per year" to 5 and it turns green.
3. **Find the keys.** Click through the files. Highlighted lines are keys. `symmetric.py` is left alone, and
   `old_helpers.py` shows no keys even though it holds one, which is a blind spot the page admits.
4. **Switch to the Basic scanner.** It finds 7 keys instead of 9.
5. **Rank by risk.** Drag the sensitivity slider to 0 and the levels spread out.
6. **Plan the migration.** Drag "Preview the migration" and fixed keys turn green.
7. **Results.** Click **Run the checks** to show accuracy and speed from your own backend.
8. **Tool.** Paste some code on **Scan code**, then open **Plan migration** and **Policy file**: both use your scan.

## What is real and what is an illustration

* **Real:** every finding, risk score, CBOM and policy comes from the backend. The timeline's result is also
  checked by the backend, and the page says when it agrees.
* **Illustration:** the picture on the Home page uses fixed example numbers. The year-by-year plan and the
  "Preview the migration" slider are worked out in the browser from the real findings; they do not rescan code.
* **Not in the browser:** the C++ shim. The site shows the policy it reads and the commands to run it. The shim
  uses toy algorithms and is not secure cryptography.

## Code map

```
src/App.tsx                 page shell, navigation, footer, backend status
src/routes.ts               which page and tab a link opens (old links still work)
src/state.tsx               state shared between pages (latest scan, benchmark)
src/views/                  HomeView, ToolView, ShowcaseView
src/views/tool/             ScanTab, PlanTab, PolicyTab
src/views/showcase/         DemoSection, BuiltSection
src/components/             ExposureTimeline, ExposurePanel, CodeView, Slider, ...
src/api.ts                  typed calls to the backend, readable error messages
src/lib.ts                  pure logic: ranking, schedule, Mosca's inequality, wording
src/demoProject.ts          the sample project and the scanner examples
src/styles.css              all styling; the colours are the variables at the top
vite.config.ts              dev server; forwards /api/* to http://127.0.0.1:8000
```

## Tests and checks

```bash
npm test             # unit tests for src/lib.ts and src/routes.ts
npm run build        # type-checks, then builds
```

## Troubleshooting

* **"Can't reach the backend":** start the backend (command above). It must listen on port 8000. If you use
  another port, change `backend` in `vite.config.ts`.
* **Old content after an update:** run `npm install` again and restart `npm run dev`.
* **An error appears under the demo or the scanner:** read it. It comes from the backend and names the problem.
