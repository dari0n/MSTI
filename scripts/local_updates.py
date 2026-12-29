"""Opt-in local macOS updater for the MSTI runner. No access token is required."""

import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / ".deploy"
HOME = ROOT / "backend/.env.msti-local"
REPO = "dari0n/MSTI"
BRANCH = "dev/Lika08-gen"
REMOTE = f"https://github.com/{REPO}.git"
RUNS = (
    f"https://api.github.com/repos/{REPO}/actions/workflows/470596089/runs"
    "?event=push&branch=dev%2FLika08-gen&per_page=1"
)
SHA = re.compile("[0-9a-f]{40}")
CONTRACT = [
    "backend/migrations",
    "backend/pyproject.toml",
    "frontend/package.json",
    "frontend/package-lock.json",
    ".github/workflows/lika-ci.yml",
]


def write(name, value):
    tmp = STATE / (name + ".tmp")
    tmp.write_text(value + "\n")
    tmp.replace(STATE / name)


def read(name):
    file = STATE / name
    return file.read_text().strip() if file.is_file() else ""


def report(status, sha=""):
    event = json.dumps(
        dict(
            at=datetime.now(timezone.utc).isoformat(),
            status=status,
            active=read("current"),
            target=sha,
        ),
        ensure_ascii=False,
    )
    write("status.json", event)
    print(event, flush=True)


def git(*args):
    return subprocess.check_output(
        ["git", *args],
        cwd=ROOT,
        text=True,
        timeout=90,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    ).strip()


def eligible(run):
    sha = run.get("head_sha", "")
    if (
        run.get("event") == "push"
        and run.get("head_branch") == BRANCH
        and run.get("workflow_id") == 470596089
        and (run.get("head_repository") or {}).get("full_name") == REPO
        and (run.get("actor") or {}).get("id") == 206520368
        and run.get("status") == "completed"
        and run.get("conclusion") == "success"
        and SHA.fullmatch(sha)
    ):
        return sha
    return ""


def latest():
    req = Request(
        RUNS,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "MSTI-local-updater",
            "Cache-Control": "no-cache",
        },
    )
    with urlopen(req, timeout=20) as response:
        runs = json.load(response)["workflow_runs"]
    return eligible(runs[0]) if runs else ""


def prepare(sha):
    if not SHA.fullmatch(sha):
        raise ValueError("Invalid revision")
    base = read("baseline")
    if not SHA.fullmatch(base):
        raise RuntimeError("Missing trusted baseline")
    active = read("current") or base
    if not (ROOT / ".git").is_dir():
        raise RuntimeError("Repository unavailable")
    if subprocess.run(
        ["git", "cat-file", "-e", sha + "^{commit}"],
        cwd=ROOT,
        stderr=subprocess.DEVNULL,
    ).returncode:
        git("fetch", "--no-tags", "--no-write-fetch-head", REMOTE, sha)
    if git("merge-base", active, sha) != active:
        raise RuntimeError("Non-fast-forward update requires review")
    if git("diff", "--name-only", base, sha, "--", *CONTRACT):
        raise RuntimeError("Dependencies, migrations or CI changed; review required")
    target = STATE / sha
    if target.is_dir():
        if (
            not (target / "app/main.py").is_file()
            or not (target / "web/server.js").is_file()
        ):
            raise RuntimeError("Incomplete build")
        return
    with tempfile.TemporaryDirectory(dir=STATE) as temp:
        folder = Path(temp)
        archive = folder / "source.tar"
        git("archive", "--output=" + str(archive), sha, "backend/app", "frontend")
        with tarfile.open(archive) as files:
            if any(not (item.isfile() or item.isdir()) for item in files):
                raise RuntimeError("Unexpected link in source archive")
            files.extractall(folder, filter="data")
        web = folder / "frontend"
        release = folder / "release"
        release.mkdir()
        (folder / "backend/app").rename(release / "app")
        env = {
            k: os.environ[k]
            for k in ("PATH", "HOME", "TMPDIR", "LANG")
            if k in os.environ
        }
        env.update(
            NEXT_TELEMETRY_DISABLED="1",
            NEXT_PUBLIC_MSTI_REVISION=sha,
            API_INTERNAL_URL="http://127.0.0.1:8000",
            MAILSEC_ENVIRONMENT="test",
            MAILSEC_DATABASE_URL="sqlite+aiosqlite:///:memory:",
            MAILSEC_SECRET_KEY=os.urandom(32).hex(),
        )
        subprocess.run(
            [
                sys.executable,
                "-c",
                "import app.main; from app.services.publisher import dispatch_pending",
            ],
            cwd=release,
            env=env,
            check=True,
            timeout=60,
        )
        if git(
            "diff",
            "--name-only",
            base,
            "--",
            "frontend/package.json",
            "frontend/package-lock.json",
        ):
            raise RuntimeError("Local package files differ from trusted baseline")
        deps = ROOT / "frontend/node_modules"
        subprocess.run(
            [
                "cp",
                "-cR" if sys.platform == "darwin" else "-R",
                str(deps),
                str(web / "node_modules"),
            ],
            check=True,
            timeout=180,
        )
        subprocess.run(
            ["npm", "run", "build"], cwd=web, env=env, timeout=360, check=True
        )
        standalone = web / ".next/standalone"
        shutil.copytree(
            web / ".next/static", standalone / ".next/static", dirs_exist_ok=True
        )
        if (web / "public").is_dir():
            shutil.copytree(web / "public", standalone / "public", dirs_exist_ok=True)
        if not (standalone / "server.js").is_file():
            raise RuntimeError("Missing standalone server")
        standalone.rename(release / "web")
        release.rename(target)


def restart(sha):
    write("current", sha)
    subprocess.run([sys.executable, str(HOME / "restart.py")], check=True, timeout=50)
    for _ in range(15):
        try:
            with urlopen("http://127.0.0.1:8080/login", timeout=3) as page:
                if page.status != 200:
                    continue
            with urlopen(
                "http://127.0.0.1:8080/api/v1/health/ready", timeout=3
            ) as response:
                if json.load(response)["status"] == "ready" and read("running") == sha:
                    return
        except (OSError, ValueError):
            pass
        time.sleep(1)
    raise RuntimeError("Readiness check failed")


def activate(sha):
    old = read("current")
    if (
        not SHA.fullmatch(old)
        or not SHA.fullmatch(sha)
        or not (STATE / sha / "web/server.js").is_file()
    ):
        raise RuntimeError("Missing release")
    write("previous", old)
    write("pending", sha)
    try:
        restart(sha)
    except Exception:
        write("paused", "startup failure")
        restart(old)
        write("pending", "")
        report("rolled back", sha)
        raise RuntimeError("Rolled back after startup failure") from None
    write("pending", "")
    report("installed", sha)


def check(watching=False):
    if read("paused"):
        return report("paused")
    sha = latest()
    if not sha:
        return report("waiting for successful owner push")
    if sha == read("current"):
        return report("up to date", sha)
    report("building", sha)
    prepare(sha)
    if (
        read("paused")
        or sha != latest()
        or git("ls-remote", REMOTE, "refs/heads/" + BRANCH).split()[0] != sha
    ):
        return report("superseded or paused", sha)
    if watching and (not runner_active() or read("paused")):
        return report("stopped or paused", sha)
    activate(sha)
    for path in STATE.iterdir():
        if (
            SHA.fullmatch(path.name)
            and path.name not in {sha, read("previous")}
            and not path.is_symlink()
        ):
            if (path / "web/server.js").is_file() and (path / "app/main.py").is_file():
                shutil.rmtree(path)


def main(command):
    os.umask(0o077)
    STATE.mkdir(exist_ok=True)
    if command == "watch":
        # Hold this separate lock across sleeps and runner restarts.
        watcher = (STATE / "watch.lock").open("a+")
        try:
            fcntl.flock(watcher, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
    if command == "status":
        print(
            read("status.json"),
            "pause:",
            read("paused") or "off",
            "running:",
            read("running"),
        )
        return
    if command in ("pause", "resume", "rollback"):
        write("paused", "" if command == "resume" else "manual")
        if command != "rollback":
            return
    if command not in ("watch", "check", "rollback", "prepare"):
        sys.exit("Use watch, status, check, pause, resume, rollback or prepare")
    with (STATE / "update.lock").open("a+") as lock:
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                if command == "watch":
                    time.sleep(10)
                    continue
                sys.exit("Update in progress")
            try:
                if command == "watch" and read("pending"):
                    write("paused", "interrupted activation")
                    report("interrupted activation: verify running version")
                    return
                if command == "prepare":
                    return prepare(sys.argv[2])
                if command == "rollback":
                    return activate(read("previous"))
                if command == "watch" and not runner_active():
                    return
                check(watching=command == "watch")
            except Exception as exc:
                report(
                    type(exc).__name__
                    + (": " + str(exc) if isinstance(exc, RuntimeError) else "")
                )
                if command != "watch":
                    raise
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)
            if command != "watch":
                return
            time.sleep(180)


def runner_active():
    with (HOME / "runner.lock").open("a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "status")
