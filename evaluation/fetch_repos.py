"""Download the pinned repositories. Their code is only read, never run.

    python fetch_repos.py                    (the six projects in repos.json)
    python fetch_repos.py repos_wide.json    (the 44 further projects)
"""
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from common import REPOS_DIR, load_repos

NO_PROMPT = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}


def git(*args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env=NO_PROMPT).stdout.strip()


def fetch(repo):
    target = REPOS_DIR / repo["name"]
    if not (target / ".git").exists():
        target.mkdir(parents=True, exist_ok=True)
        git("init", "-q", cwd=target)
        git("config", "core.autocrlf", "false", cwd=target)
        git("config", "core.symlinks", "false", cwd=target)
        git("config", "core.longpaths", "true", cwd=target)
        git("remote", "add", "origin", repo["url"], cwd=target)
    git("fetch", "-q", "--depth", "1", "origin", repo["commit"], cwd=target)
    git("checkout", "-q", "--force", repo["commit"], cwd=target)
    head = git("rev-parse", "HEAD", cwd=target)
    if head != repo["commit"]:
        raise SystemExit(f"{repo['name']}: expected {repo['commit']}, got {head}")
    return f"{repo['name']}: {head}"


def main():
    failed = 0
    repos = load_repos(*sys.argv[1:2])
    with ThreadPoolExecutor(8) as pool:
        for repo, job in [(r, pool.submit(fetch, r)) for r in repos]:
            try:
                print(job.result())
            except subprocess.CalledProcessError as error:
                failed += 1
                print(f"{repo['name']}: FAILED {error.stderr.strip()[-300:]}")
    if failed:
        raise SystemExit(f"{failed} of {len(repos)} could not be downloaded")


if __name__ == "__main__":
    main()
