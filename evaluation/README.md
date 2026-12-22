# Real-repo evaluation

Measures the scanner on six pinned open-source projects, next to the old
scanner and a plain RegEx tool. Results: [`results/scores.md`](results/scores.md).

## What the numbers say

Libraries the scanner supports, provisional labels:

| Projects | Scanner | Found | Missed | False alarms |
|---|---|---|---|---|
| Unseen (certbot, OpenVPN) | Plain RegEx | 13 | 2 | 3 |
| | Original scanner | 2 | 13 | 0 |
| | New scanner, first version | 5 | 10 | 0 |
| | New scanner, improved | 9 | 6 | 0 |
| Used for improving (other four) | Plain RegEx | 33 | 9 | 19 |
| | Original scanner | 1 | 41 | 0 |
| | New scanner, first version | 23 | 19 | 0 |
| | New scanner, improved | 36 | 6 | 0 |

- The new scanner finds far more than the original and gave no false alarm in
  any sample. Most of the gain is because the original looked only for keys
  being *created*. Counting only those, the unseen projects have 3: the original
  found 2 and the new one 3.
- **On unseen projects plain RegEx still found more.** The sample is too small
  to say which is better overall. The new scanner trades some misses for
  results that need no sorting through.
- Counting uses of *any* library, the unseen projects have 19: the new scanner
  found 9 and plain RegEx 15.
- Quote the *unseen* rows. The scanner was improved after its misses on the
  other four were read, so those rows flatter it.

## Commands

Run from this folder. Third-party code is downloaded and read, never run.

```bash
python fetch_repos.py
python run_scanners.py regex
python run_scanners.py old            # tag baseline-2026-12-21, best C++ rules
python run_scanners.py old_basic      # same tag, the two-rule C++ scanner /scan used
python run_scanners.py new_first --python ../backend/.venv/Scripts/python.exe  # before improvement
python run_scanners.py new --backend ../backend --python ../backend/.venv/Scripts/python.exe
python score.py                       # rewrites results/scores.md and scores.json
python agreement.py                   # compares the two labelling passes
python -m pytest tests                # needs pytest
```

Do not run `sample.py --force`: it redraws the sample and erases the labels.

## Are the labels right?

The labels were **proposed by an AI assistant**. A second pass then labelled all
274 rows again without seeing the first answers or any scanner result
([`second_pass/`](second_pass)). The two gave the same label for 267 of 274 rows
(97%). With the second set of labels the new scanner still finds 9 uses in the
unseen projects and misses 7 instead of 6
([`results/agreement.md`](results/agreement.md)).

The second pass was an AI assistant too, so this shows that the rules are clear,
not that a person agrees. Until a person checks the labels, every score is
provisional.

### Checking them by hand

Start with the seven rows where the passes differ, listed at the end of
`results/agreement.md`.

1. Read [`LABELLING.md`](LABELLING.md).
2. For each row in `labels/*.csv` (274 in total), open the file at that line and
   decide **before** looking at `proposed_label`.
3. Write your label in `human_label` and your name in `reviewer`, even if you
   agree. Do not look at scanner results first.
4. Run `score.py` again. The status line changes only when every row is done.

Ideally both students label the same 30 rows separately and report how often
they agree.

## Method

- **Sample.** `sample.py` finds every statement that mentions a name on a broad
  list of crypto APIs, meant to be wider than the scanners' rules and including
  libraries none of them support. It draws up to 50 per repo at random with a fixed seed.
  Mosquitto has only 24, so all are used.
- **Matching.** A finding is a hit if it is anywhere inside the sampled
  statement, so calls spread over several lines are treated fairly.
- **Order of work.** The RegEx patterns, sampler and labelling rules were
  committed before the labels, and the labels before any scanner result. The
  narrowed sampler described below was committed together with the first labels,
  so for that change the git history alone cannot show the order.
- **Held-out projects.** After the first run, the misses were read and one kind
  was fixed: loading a key whose algorithm the code does not show. Certbot and
  OpenVPN were sampled before that change and labelled without seeing any
  scanner output. No detection rule has been changed since they were scored; any
  later change based on them needs new unseen projects. A later audit fixed slow
  inputs and unknown key sizes; a rerun on all six projects gave the same 172
  findings.
- **One correction.** The first draw was full of IBM `Qc3_*` constants and
  `"rsa.key"` file names. Those two patterns were narrowed and the sample was
  redrawn once, before labelling and before any scanner ran.

## Limits

- Samples are small. Quote the counts and the intervals, not just the
  percentages; per-repo and key-generation figures are especially weak.
- Recall means "of the uses our broad list can see". A use that mentions no
  listed name is missed by everyone and does not appear. Examples in OpenVPN:
  `PEM_read_bio_Parameters`, `SSL_CTX_set0_tmp_dh_pkey`, `PKCS12_parse` and
  `SSL_CTX_use_cert_and_key`. The true share of misses is therefore higher.
- Precision covers only findings that fall in the sample. Findings elsewhere,
  such as an odd false alarm the list does not match, are not judged.
- Calls to a project's own wrapper (`algo.sign(...)`) count as not a use.
  Fifteen of the 16 sampled RegEx false alarms in PyJWT are of this kind, so its
  precision there depends on that rule.
- The six repositories were chosen by hand. They are crypto-heavy apart from
  mosquitto and do not represent all software.
- Some excerpts and strings in the labels are public test keys from those
  projects; only their first line is copied.
