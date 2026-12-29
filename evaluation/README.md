# Real-repo evaluation

How well the scanner works on real open-source projects. There are two studies:

1. **50 projects** (December 2026): the numbers to quote. Below.
2. **Six projects**: the earlier, smaller study. [Further down](#the-earlier-study-six-projects).

Every project, with its files, lines and findings: [`REPOS.md`](REPOS.md).

## The 50-project study

The scanner read **14,066,061 lines in 34,291 files** (9.6 million lines of C and
C++, 4.5 million of Python) and made 2,660 findings; the version before made 1,311.
The size or curve was known for 521 of them, and 948 are keys whose algorithm the code
does not show.

32 projects were used to improve the scanner: AI assistants read their code and
listed 655 uses it had missed, and rules were added for them. The other 18 were
kept apart. Their 338 sampled statements were labelled **before**
the scanner was run on them, and no rule was changed afterwards. Later work only
made it faster; the findings on all 50 projects stayed the same.

On the 18 unseen projects, which hold 73 real uses in the sample:

| Tool | Found | Missed | False alarms |
|---|---|---|---|
| Plain text search | 42 (58%) | 31 | 45 |
| Scanner before (commit 18ef486) | 35 (48%) | 38 | 2 |
| **Scanner now** | **55 (75%)** | 18 | 5 |

With intervals, by project and by library: [`results_wide/scores.md`](results_wide/scores.md).

- The true share it finds could be between 64% and 84%, because this is a sample.
- It found 18 uses that the text search missed; the text search found 5 that it
  missed.
- **11 of the 18 misses belong to an operation it does report**, a few lines
  away. One signature takes several statements, and it reports only one. That
  was judged by reading them after the scores were known.
- The other seven: Nettle (2), M2Crypto, a copied ed25519 library, two key
  points handled by hand in OpenSSL, and one Python key exchange whose key comes
  from another function.
- The five false alarms: two calls to a project's own smart-card module, two
  lines that only prepare a key made on the next line, and one post-quantum
  signature check.

On the 32 projects used for improving, it now finds 499 of the 655 listed misses.
Do not quote that as accuracy: the rules were written for them.

**A check of the new findings.** Of the 983 findings that were new at that point,
240 were picked, at most five of a kind, and read one by one by three AI
assistants: 229 were right, 3 had a wrong detail, 6 were false alarms and 2 were
unclear. The false alarms were then fixed.

### Speed

All 50 projects took **42 seconds** on one laptop (i7-13620H, Windows 11, other
programs running), with large projects shared between processor cores.

On one core, it is about **4 times as fast** as the version before:

| Ten largest projects, 8.3 million lines | Processor time |
|---|---|
| Before (commit 18ef486) | 140.5 s |
| Now | 35.8 s |

One run each. The gain differs a lot between projects: from 1.6 times (postgres)
to 14 times (pandas). Files and functions that mention nothing the scanner knows
are now passed over. The findings are the same with and without these shortcuts, on
all 50 projects.

### Commands

Run from this folder with the backend's Python. Third-party code is downloaded
and read, never run. The downloads need about 1.4 GB.

```bash
python fetch_repos.py                         # the first six
python fetch_repos.py repos_wide.json         # the other 44
python scan_wide.py before                    # commit 18ef486
python scan_wide.py after --backend ../backend
python scan_wide.py regex                     # plain text search
python score_wide.py                          # results_wide/scores.md
python list_repos.py                          # REPOS.md
python time_wide.py all                       # results_wide/speed.json
python time_wide.py compare                   # the same, against commit 18ef486
```

Do not run `wide_sample.py test` again: it redraws the sample.

### How the 18 projects were labelled

`wide_sample.py` finds every statement that mentions a name on a broad list of
crypto words and draws up to 20 per project with a fixed seed. Two AI assistants
labelled every statement separately, following [`LABELLING.md`](LABELLING.md).
They agreed on 332 of 338, and a third settled the other six. No person has
checked them yet, so **these scores are provisional**. To check them, fill in
`human_label` and `reviewer` in `labels_wide/*.csv` and run `score_wide.py`.

The scanner files, the sample and the scores were saved in one upload, so the git
history does not show the order of work.

## The earlier study: six projects

Kept as it was, for the scanner of commit 18ef486. **None of these six projects is
unseen any more**, because their misses were read for the 50-project study.

### What the numbers say

Results: [`results/scores.md`](results/scores.md). Only OpenSSL, `cryptography` and
PyCryptodome, provisional labels. "Unseen" means unseen at that time:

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

### Commands of the earlier study

Run from this folder. Third-party code is downloaded and read, never run.

```bash
python fetch_repos.py
python run_scanners.py regex
python run_scanners.py old            # tag baseline-2026-12-21, best C++ rules
python run_scanners.py old_basic      # same tag, the two-rule C++ scanner /scan used
python run_scanners.py new_first --python ../backend/.venv/Scripts/python.exe  # before improvement
python run_scanners.py new --python ../backend/.venv/Scripts/python.exe        # commit 18ef486
python score.py                       # rewrites results/scores.md and scores.json
python agreement.py                   # compares the two labelling passes
python -m pytest tests                # needs pytest
```

Do not run `sample.py --force`: it redraws the sample and erases the labels.

### Are the labels right?

The labels were **proposed by an AI assistant**. A second pass then labelled all
274 rows again without seeing the first answers or any scanner result
([`second_pass/`](second_pass)). The two gave the same label for 267 of 274 rows
(97%). With the second set of labels the new scanner still finds 9 uses in the
unseen projects and misses 7 instead of 6
([`results/agreement.md`](results/agreement.md)).

The second pass was an AI assistant too, so this shows that the rules are clear,
not that a person agrees. Until a person checks the labels, every score is
provisional.

#### Checking them by hand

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

### Method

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
  scanner output. No detection rule was changed after they were scored, until
  the 50-project study used them for improving.
- **One correction.** The first draw was full of IBM `Qc3_*` constants and
  `"rsa.key"` file names. Those two patterns were narrowed and the sample was
  redrawn once, before labelling and before any scanner ran.

## Limits of both studies

- Samples are small. Quote the counts and the intervals, not just the
  percentages; per-repo and key-generation figures are especially weak.
- Recall means "of the uses our broad list can see". A use that mentions no
  listed name is missed by everyone and does not appear, so the true share of
  misses is somewhat higher.
- Precision covers only findings that fall in the sample. Findings elsewhere,
  such as an odd false alarm the list does not match, are not judged.
- Calls to a project's own wrapper (`algo.sign(...)`) count as not a use.
  Fifteen of the 16 sampled RegEx false alarms in PyJWT are of this kind, so its
  precision there depends on that rule.
- The projects were chosen by hand. Most use a lot of cryptography, so they do
  not represent all software.
- Some excerpts and strings in the labels are public test keys from those
  projects; only their first line is copied.
