# Web demo

A browser front end for PQC-Agility-Lab. It has three pages:

| Page | What it is for |
|---|---|
| **Demo** | A guided story on a made-up project ("Acme Secure Messenger"): find the keys, rank them by risk, plan the migration, protect with a policy. This is the page to present. |
| **Scan code** | Paste your own Python or C/C++ code and see the findings, the CBOM (JSON) and the policy (YAML). |
| **Benchmark** | Runs the backend benchmark: scanner accuracy, speed, and what the scanners cannot see. |

## Run it

You need the backend and the frontend running at the same time, in two terminals.

```bash
# terminal 1: the backend (from the repository root)
cd backend
source .venv/bin/activate          # Windows: .venv\Scripts\activate
uvicorn app.main:app --reload

# terminal 2: the frontend
cd frontend
npm install
npm run dev                        # http://localhost:5173
```

The page shows "Backend online" in the top right when the two are connected. If the backend is not
running, a red banner says so and gives the command to start it.

For a smoother demo on a projector, build once and serve the built files:

```bash
npm run build
npm run preview                    # http://localhost:4173
```

Fonts are bundled, so the page looks the same without an internet connection.

## A three-minute demo

1. **Open the Demo page.** Read the headline aloud. Point at the timeline: the blue bar is how long
   the data must stay secret, the red line is when quantum computers can break RSA and ECC.
2. **Click "Run the demo".** The scanner reads six files. The blue "Replace keys" bar appears and the
   verdict turns red: with these numbers the data is exposed for 2 years.
3. **Drag "Keys your team can replace per year" to 5.** The verdict turns green. This is the argument
   for planning the migration.
4. **Scroll to "Find the keys".** Click through the files. Highlighted lines are the keys. Note
   `symmetric.py` is left alone, and `old_helpers.py` shows no keys even though it contains one: the
   scanner's blind spot, stated honestly in the page.
5. **Switch to "Basic scanner".** It finds 7 keys instead of 9: the extended scanner recognises more
   OpenSSL calls.
6. **Go to "Rank them by risk".** Drag the sensitivity slider to 0: the levels spread out.
7. **Go to "Plan the migration".** Drag "Preview the migration": fixed keys turn green in the ranking.
8. **Finish on "Protect with a policy".** Copy the policy and show it driving the C++ shim.

## What is real and what is an illustration

* **Real:** every finding, risk score, CBOM and policy comes from the backend (`POST /cbom`, or
  `POST /scan` with the basic scanner). The timeline's verdict is also checked by the backend
  (`POST /simulation`); the page says so when they agree.
* **Illustration:** the year-by-year plan and the "Preview the migration" slider are computed in the
  browser from the ranked findings. They mirror the backend planner but do not rescan the code.
* **Not in the browser:** the C++ shim. The page shows the policy it would read and the commands to run
  it. The shim uses toy algorithms, so it is not secure cryptography.

## Code map

```
src/App.tsx            page shell, navigation, backend status
src/views/             DemoView, ScannerView, BenchmarkView
src/components/        ExposureTimeline (the SVG timeline), CodeView, Slider, ...
src/api.ts             typed calls to the backend, readable error messages
src/lib.ts             pure logic: ranking, schedule, Mosca's inequality, wording
src/lib.test.ts        unit tests for lib.ts
src/demoProject.ts     the sample project and the scanner examples
src/styles.css         all styling (colours and fonts are variables at the top)
vite.config.ts         dev server; forwards /api/* to http://127.0.0.1:8000
```

## Tests and checks

```bash
npm test             # 18 unit tests for the logic in src/lib.ts
npm run build        # type-checks, then builds
```

## Troubleshooting

* **"Can't reach the backend":** start the backend (command above). It must listen on port 8000; if
  you use another port, change `backend` in `vite.config.ts`.
* **Blank page or old content after an update:** run `npm install` again, then restart `npm run dev`.
* **The Demo page says "Scanning" and then shows an error:** read the red message; it comes from the
  backend and names the problem.
