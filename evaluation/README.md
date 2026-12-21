# Real-repo evaluation

Measures the scanner on four pinned open-source projects, next to the old
scanner and a plain RegEx tool. Results: [`results/scores.md`](results/scores.md).

## Commands

Run from this folder. Third-party code is downloaded and read, never run.

```bash
python fetch_repos.py
python run_scanners.py regex
python run_scanners.py old            # tag baseline-2026-12-21, best C++ rules
python run_scanners.py old_basic      # same tag, the two-rule C++ scanner /scan used
python run_scanners.py new --backend ../backend --python ../backend/.venv/Scripts/python.exe
python score.py                       # rewrites results/scores.md and scores.json
python -m pytest tests                # needs pytest
```

Do not run `sample.py --force`: it redraws the sample and erases the labels.

## Checking the labels by hand

The labels were **proposed by an AI assistant**. Until a person checks them,
every score is provisional.

1. Read [`LABELLING.md`](LABELLING.md).
2. For each row in `labels/*.csv` (174 in total), open the file at that line and
   decide **before** looking at `proposed_label`.
3. Write your label in `human_label` and your name in `reviewer`, even if you
   agree. Do not look at scanner results first.
4. Run `score.py` again. The status line changes only when every row is done.

Ideally both students label the same 30 rows separately and report how often
they agree.

## Method

- **Sample.** `sample.py` finds every statement that mentions a name on a broad
  list of crypto APIs, wider than any scanner's rules and including libraries
  none of them support. It draws up to 50 per repo at random with a fixed seed.
  Mosquitto has only 24, so all are used.
- **Matching.** A finding is a hit if it is anywhere inside the sampled
  statement, so calls spread over several lines are treated fairly.
- **Order of work.** The RegEx patterns, sampler and labelling rules were
  committed before any row was labelled, and the labels before any scanner ran.
- **One correction.** The first draw was full of IBM `Qc3_*` constants and
  `"rsa.key"` file names. Those two patterns were narrowed and the sample was
  redrawn once, before labelling and before any scanner ran.

## Limits

- Samples are small. Quote the counts and the intervals, not just the
  percentages; per-repo and key-generation figures are especially weak.
- Recall means "of the uses our broad list can see". A use that mentions no
  listed name is missed by everyone and does not appear.
- Precision covers only findings that fall in the sample. Findings elsewhere,
  such as an odd false alarm the list does not match, are not judged.
- Calls to a project's own wrapper (`algo.sign(...)`) count as not a use.
  Fifteen of the 16 sampled RegEx false alarms in PyJWT are of this kind, so its
  precision there depends on that rule.
- The four repositories were chosen by hand. They are crypto-heavy apart from
  mosquitto and do not represent all software.
- Some excerpts and strings in the labels are public test keys from those
  projects; only their first line is copied.
