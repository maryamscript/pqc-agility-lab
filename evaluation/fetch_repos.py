"""Download the pinned repositories. Their code is only read, never run."""
import subprocess

from common import REPOS_DIR, load_repos


def git(*args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def main():
    for repo in load_repos():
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
        print(f"{repo['name']}: {head}")


if __name__ == "__main__":
    main()
