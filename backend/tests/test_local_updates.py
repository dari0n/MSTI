import importlib.util
from pathlib import Path
from unittest.mock import Mock

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/local_updates.py"
spec = importlib.util.spec_from_file_location("local_updates", SCRIPT)
updater = importlib.util.module_from_spec(spec)
spec.loader.exec_module(updater)
OLD = "a" * 40
NEW = "b" * 40


@pytest.fixture
def local(tmp_path, monkeypatch):
    monkeypatch.setattr(updater, "STATE", tmp_path)
    for sha in (OLD, NEW):
        folder = tmp_path / sha / "web"
        folder.mkdir(parents=True)
        (folder / "server.js").touch()
    updater.write("current", OLD)
    monkeypatch.setattr(updater, "latest", lambda: NEW)
    monkeypatch.setattr(updater, "prepare", Mock())
    monkeypatch.setattr(updater, "git", lambda *args: NEW + " refs/heads/dev/Lika08-gen")
    # No real process or network, including for the failure cases.
    monkeypatch.setattr(updater, "restart", lambda sha: updater.write("current", sha))
    return updater


def test_only_owner_push_with_successful_ci():
    run = dict(
        event="push",
        head_branch=updater.BRANCH,
        workflow_id=470596089,
        head_repository={"full_name": updater.REPO},
        actor={"id": 206520368},
        status="completed",
        conclusion="success",
        head_sha=NEW,
    )
    assert updater.eligible(run) == NEW
    for key, value in [
        ("event", "pull_request"),
        ("head_branch", "master"),
        ("workflow_id", 0),
        ("head_repository", None),
        ("actor", {"id": 1}),
        ("status", "in_progress"),
        ("conclusion", "failure"),
        ("head_sha", "../outside"),
    ]:
        assert not updater.eligible(run | {key: value})


def test_update_and_pause(local):
    local.main("pause")
    local.check()
    local.prepare.assert_not_called()
    local.main("resume")
    local.check()
    assert local.read("current") == NEW and local.read("previous") == OLD
    local.check()
    local.prepare.assert_called_once_with(NEW)
    local.main("rollback")
    assert local.read("current") == OLD and local.read("paused")


def test_newer_push_during_build(local, monkeypatch):
    monkeypatch.setattr(local, "latest", Mock(side_effect=[NEW, "c" * 40]))
    local.check()
    assert local.read("current") == OLD


def test_branch_moved_before_ci_indexed(local, monkeypatch):
    monkeypatch.setattr(local, "git", lambda *args: "c" * 40 + " refs/heads/dev/Lika08-gen")
    local.check()
    assert local.read("current") == OLD


def test_bad_build_preserves_current(local):
    local.prepare.side_effect = RuntimeError("build failed")
    with pytest.raises(RuntimeError, match="build failed"):
        local.check()
    assert local.read("current") == OLD and not local.read("pending")


def test_bad_startup_rolls_back_and_pauses(local, monkeypatch):
    def restart(sha):
        local.write("current", sha)
        if sha == NEW:
            raise RuntimeError("health check")

    monkeypatch.setattr(local, "restart", restart)
    with pytest.raises(RuntimeError, match="Rolled back"):
        local.check()
    assert local.read("current") == OLD and local.read("paused") and not local.read("pending")
