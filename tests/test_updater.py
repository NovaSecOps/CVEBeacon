"""Offline hostile-release and native update transaction coverage."""
from dataclasses import replace
from functools import partial
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from types import SimpleNamespace
import zipfile

import httpx
import pytest

from cvebeacon import backup, updater as u, update_state
from cvebeacon.config import HttpConfig, UpdateConfig, load_config
from cvebeacon.errors import CVEBeaconError
from cvebeacon.http import HttpClient
from cvebeacon.locking import RunInProgress, RunLock
from cvebeacon.private_storage import private_directory
from cvebeacon.state import StateStore
from cvebeacon.watch.store import WatchStore
from cvebeacon.web_assets import client_key
from watch_support import write_config


@pytest.fixture(autouse=True)
def _feed_versions_assume_running_0_1_0(monkeypatch):
    # The fake release feeds in this module are built around a running 0.1.0.
    import cvebeacon.updater as updater_module

    real = updater_module.installed_version
    monkeypatch.setattr(updater_module, "installed_version",
                        lambda name: "0.1.0" if name == "cvebeacon" else real(name))

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Native apply is Linux-only; other installations are check-only")


def wheel_bytes(name, version, requires=()):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        metadata += "".join("Requires-Dist: " + item + "\n" for item in requires)
        archive.writestr(f"{name}-{version}.dist-info/METADATA", metadata)
    return output.getvalue()


@pytest.fixture
def signed(tmp_path):
    key = tmp_path / "key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    signers = tmp_path / "signers"
    signers.write_text('cvebeacon-release namespaces="cvebeacon-release" ' + key.with_suffix(".pub").read_text())
    files = {"cvebeacon-0.1.1-py3-none-any.whl": wheel_bytes("cvebeacon", "0.1.1"),
             "dependency-1.0-py3-none-any.whl": wheel_bytes("dependency", "1.0")}
    manifest = tmp_path / "SHA256SUMS"
    manifest.write_text("".join(hashlib.sha256(raw).hexdigest() + "  " + name + "\n" for name, raw in files.items()))
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n", "cvebeacon-release", str(manifest)], check=True, capture_output=True)
    files.update(SHA256SUMS=manifest.read_bytes(), **{"SHA256SUMS.sig": manifest.with_suffix(".sig").read_bytes()})
    row = {"tag_name": "v0.1.1", "draft": False, "prerelease": False, "body": "<script>release notes</script>",
           "assets": [{"name": name, "browser_download_url": "https://attacker.invalid/untrusted"} for name in files]}
    calls = []

    def handler(request):
        calls.append(str(request.url))
        assert "Authorization" not in request.headers
        if request.url.host == "api.github.com":
            return httpx.Response(200, json=row if "/tags/" in request.url.path else [row])
        assert str(request.url).startswith("https://github.com/NovaSecOps/CVEBeacon/releases/download/v")
        name = request.url.path.rsplit("/", 1)[1]
        return httpx.Response(200, content=files[name])

    http = HttpClient(HttpConfig(retries=0), client=httpx.Client(transport=httpx.MockTransport(handler)))
    return u.Releases(UpdateConfig(enabled=True), http), files, row, signers, calls


def test_valid_signature_and_every_artifact_are_verified(signed, tmp_path):
    remote, files, _, signers, calls = signed
    release = remote.check("0.1.0")
    destination = tmp_path / "download"
    destination.mkdir()
    assert set(remote.verify(release, destination, signers)) == {name for name in files if name.endswith(".whl")}
    assert len(calls) == 1 + len(files)
    assert calls[0] == "https://api.github.com/repos/NovaSecOps/CVEBeacon/releases?per_page=10"


def test_upgrade_guide_checks_the_key_even_with_a_public_key_comment(signed, tmp_path):
    guide = (Path(__file__).parents[1] / "docs/UPGRADING.md").read_text(encoding="utf-8")
    function = guide[guide.index("verify_signer_preflight() {"):guide.index("\nSIGNER_PREFLIGHT_OK=0")]
    fingerprint = subprocess.check_output(
        ["ssh-keygen", "-lf", tmp_path / "key.pub"], text=True
    ).split()[1]
    signers = signed[3]
    signers.write_text(signers.read_text(encoding="utf-8").rstrip() + " release key\n",
                       encoding="utf-8", newline="\n")

    def check(expected):
        return subprocess.run(
            ["sh", "-c", function + "\nverify_signer_preflight"], cwd=tmp_path,
            env={**os.environ, "SIGNERS_FILE": str(signers), "TRUSTED_FINGERPRINT": expected},
        ).returncode

    assert check(fingerprint) == 0
    assert check("SHA256:wrong") != 0



def _published_list(newest, count, assets):
    """A release list shaped like GitHub's: each asset carries about 2 KB of metadata."""
    rows = []
    for index in range(count):
        version = f"0.2.{newest - index}"
        names = ["SHA256SUMS", "SHA256SUMS.sig"] + [f"dependency{n}-1.0-py3-none-any.whl" for n in range(assets - 2)]
        rows.append({"tag_name": "v" + version, "draft": False, "prerelease": False, "body": "x" * 6000,
                     "assets": [{"name": name, "uploader": {"login": "release-bot", "padding": "p" * 1800},
                                 "browser_download_url": "https://github.invalid/" + name} for name in names]})
    return rows


def test_a_release_list_larger_than_the_old_512_kib_cap_is_read():
    rows = _published_list(6, 7, 45)
    body = json.dumps(rows).encode()
    assert len(body) > 512 * 1024
    http = HttpClient(HttpConfig(retries=0), client=httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(200, content=body))))
    release = u.Releases(UpdateConfig(enabled=True), http).check("0.2.5")
    assert release.version == "0.2.6" and len(release.assets) == 45


def test_a_release_list_beyond_the_bounded_cap_is_still_refused():
    body = b"[" + b" " * u.RELEASE_LIST_BYTES + b"]"
    http = HttpClient(HttpConfig(retries=0), client=httpx.Client(transport=httpx.MockTransport(
        lambda request: httpx.Response(200, content=body))))
    with pytest.raises(u.UpdateError, match="size limit"):
        u.Releases(UpdateConfig(enabled=True), http).check("0.2.5")

@pytest.mark.parametrize("mode", ["invalid", "missing", "wrong-key", "checksum"])
def test_unsigned_tampered_or_wrong_key_release_is_refused(signed, tmp_path, mode):
    remote, files, row, signers, _ = signed
    if mode == "missing":
        row["assets"] = [a for a in row["assets"] if a["name"] != "SHA256SUMS.sig"]
        with pytest.raises(u.UpdateError, match="unsigned"):
            remote.check("0.1.0")
        return
    if mode == "invalid":
        files["SHA256SUMS.sig"] = b"invalid SSH signature"
    if mode == "wrong-key":
        other = tmp_path / "other"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(other)], check=True)
        signers.write_text("cvebeacon-release " + other.with_suffix(".pub").read_text())
    if mode == "checksum":
        files["dependency-1.0-py3-none-any.whl"] = b"modified dependency"
    release = remote.check("0.1.0")
    with pytest.raises(u.UpdateError, match="checksum" if mode == "checksum" else "signature"):
        remote.verify(release, tmp_path, signers)


@pytest.mark.parametrize("change", [{"tag_name": "v0.0.9"}, {"tag_name": "v0.1.0"}, {"tag_name": "v0.2.0rc1"}, {"prerelease": True}, {"draft": True}])
def test_downgrade_equal_prerelease_and_draft_are_refused(signed, change):
    remote, _, row, _, _ = signed
    row.update(change)
    assert remote.check("0.1.0") is None
    with pytest.raises(u.UpdateError, match="newer"):
        remote.check("0.1.0", row["tag_name"][1:])


def test_prerelease_requires_explicit_opt_in(signed):
    remote, _, row, _, _ = signed
    row.update(tag_name="v0.2.0rc1", prerelease=True)
    remote.settings = replace(remote.settings, allow_prereleases=True)
    assert remote.check("0.1.0").version == "0.2.0rc1"


@pytest.mark.parametrize("name", ["../escape.whl", "/escape.whl", "SHA256SUMS", "file\n.whl", "a" * 201])
def test_asset_names_are_bounded_and_cannot_escape(signed, name):
    remote, _, row, _, _ = signed
    row["assets"].append({"name": name})
    with pytest.raises(u.UpdateError):
        remote.check("0.1.0")


def test_missing_ssh_keygen_is_clear_and_does_not_download(signed, tmp_path, monkeypatch):
    remote, _, _, signers, calls = signed
    release = remote.check("0.1.0")
    monkeypatch.setattr(u.shutil, "which", lambda *a, **k: None)
    with pytest.raises(u.UpdateError, match="ssh-keygen is required"):
        remote.verify(release, tmp_path, signers)
    assert len(calls) == 1


def test_signed_manifest_must_match_entire_asset_set(signed, tmp_path):
    remote, _, row, signers, _ = signed
    row["assets"].append({"name": "unlisted.whl"})
    with pytest.raises(u.UpdateError, match="does not match"):
        remote.verify(remote.check("0.1.0"), tmp_path, signers)


@pytest.mark.parametrize("target", ["../../escape", "/tmp/escape", "0.1.1/../../bad", "0.1.1\n", "1" * 97, "01.2", "v0.1.1", "invalid"])
def test_request_target_is_strictly_validated(tmp_path, target):
    request = tmp_path / u.REQUEST
    request.write_text(json.dumps({"version": target, "user": "admin", "time": u.stamp()}))
    with pytest.raises(u.UpdateError):
        u.read_request(request)


@pytest.mark.parametrize("payload", [b"x" * 1025, b'{}', b'{"version":"0.1.1","version":"0.1.2","user":"admin","time":"2026-01-01T00:00:00+00:00"}',
    json.dumps({"version": "0.1.1", "user": "admin", "time": "2026-01-01T00:00:00+00:00", "command": "/bin/false"}).encode(),
    json.dumps({"version": "0.1.1", "user": "admin\n", "time": "2026-01-01T00:00:00+00:00"}).encode(),
    json.dumps({"version": "0.1.1", "user": "admin", "time": "2026-99-99T00:00:00+00:00"}).encode()])
def test_hostile_request_size_fields_duplicates_and_types(tmp_path, payload):
    path = tmp_path / u.REQUEST
    path.write_bytes(payload)
    with pytest.raises(u.UpdateError):
        u.read_request(path)


def test_request_symlink_and_hardlink_are_refused(tmp_path):
    target = tmp_path / "target"
    target.write_text(json.dumps({"version": "0.1.1", "user": "admin", "time": u.stamp()}))
    path = tmp_path / u.REQUEST
    path.symlink_to(target)
    with pytest.raises(CVEBeaconError):
        u.read_request(path)
    path.unlink()
    os.link(target, path)
    with pytest.raises(CVEBeaconError):
        u.read_request(path)


def test_no_network_when_disabled_or_daily_not_opted_in(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    monkeypatch.setattr(u, "HttpClient", lambda *_: pytest.fail("network must not be initialized"))
    assert u.check(config) == {}
    assert u.check(replace(config, update=UpdateConfig(enabled=True)), daily=True) == {}


def test_daily_checks_are_one_request_and_rate_limited(signed, tmp_path):
    remote, _, _, _, calls = signed
    config = replace(write_config(tmp_path, inventory=False), update=UpdateConfig(enabled=True, daily=True))
    state = u.check(config, daily=True, http=remote.http)
    assert state["available"] == "0.1.1"
    assert len(calls) == 1
    assert u.check(config, daily=True, http=remote.http) == state
    assert len(calls) == 1


class FakeNative:
    def __init__(self, config, *, failure=None):
        self.config = config
        self.failure = failure
        self.calls = []
        self.fail_once = True
        self.versions = {"cvebeacon": "0.1.0", "cvebeacon-extensions": "0.1.0", "cvebeacon-automation": "0.1.0"}

    def inventory(self, venv):
        return self.versions

    def preflight(self, venv):
        self.unfinished_client_archive()

    def unfinished_client_archive(self):
        pass

    def service_access(self, venv):
        pass

    def directory_access(self, venv, directories):
        pass

    def active(self, unit):
        return True

    def stop(self, units):
        self.calls.append("stop")

    def start(self, units):
        self.calls.append("start")

    def freeze(self, units):
        self.calls.append("freeze")

    def lock_paths(self, python, backup=None, manifest_hash=None):
        return (self.config.watch.database.parent / u.LOCK_NAME,)

    def acquire_lock(self, lock):
        return lock.acquire()

    def backup_directory(self, path):
        path.mkdir(mode=0o700)

    def state(self, python, action, directory, manifest_hash=None):
        self.calls.append(action)
        if manifest_hash:
            assert hashlib.sha256((directory / "manifest.json").read_bytes()).hexdigest() == manifest_hash
        # These synthetic databases have no open SQLite locks to isolate.
        # The WAL, reader and contention tests below use the real child process.
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(update_state, "_copy_sqlite_bounded", partial(
                update_state._backup_copy_worker, wait_seconds=update_state.BACKUP_BUSY_WAIT_SECONDS))
            getattr(update_state, action)(self.config, self.config.config_path.parent, directory)

    def install(self, venv, artifacts, packages, target, *, python=None):
        assert packages == list(u.PACKAGES)
        assert any(artifacts.glob("*.whl"))
        self.calls.append("install")
        venv.mkdir()

    def command(self, release, command):
        self.calls.append(command)
        if command == "migrate":
            with sqlite3.connect(self.config.watch.database) as db:
                db.execute("UPDATE sentinel SET value='new'")
            with sqlite3.connect(self.config.config_path.parent / "new.sqlite3") as db:
                db.execute("CREATE TABLE introduced(id)")
            self.config.config_path.write_text(self.config.config_path.read_text() + "\n# migrated config\n")
        if command == self.failure and release.name != "0.1.0" and self.fail_once:
            self.fail_once = False
            raise u.UpdateError("synthetic migration failure")

    def probe(self, expected_version=None):
        self.calls.append("probe")
        if self.failure == "health" and expected_version != "0.1.0" and self.fail_once:
            self.fail_once = False
            raise u.UpdateError("synthetic probe failure")


@pytest.fixture
def transaction(tmp_path, signed, monkeypatch):
    prefix, data = tmp_path / "prefix", tmp_path / "data"
    prefix.mkdir()
    data.mkdir()
    config = write_config(data, inventory=False)
    for path in (config.watch.database, config.database_path, config.watch.users_database, data / "extra.sqlite3"):
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE sentinel(value)")
            db.execute("INSERT INTO sentinel VALUES ('old')")
    (prefix / "releases/0.1.0/.venv").mkdir(parents=True)
    (prefix / "current").symlink_to("releases/0.1.0", target_is_directory=True)
    policy = u.Policy(prefix, config.config_path, data, "service", signers=signed[3])
    native = FakeNative(config)
    monkeypatch.setattr(u, "protected_tree", lambda path: None)
    monkeypatch.setattr(u, "protected", lambda path, **kwargs: path)
    return u.Updater(policy, native, signed[0]), native, config


def value(path):
    with sqlite3.connect(path) as db:
        return db.execute("SELECT value FROM sentinel").fetchone()[0]


def test_apply_verifies_backs_up_migrates_switches_and_health_checks(transaction):
    updater, native, config = transaction
    assert updater.apply("0.1.1") == {"result": "updated", "version": "0.1.1"}
    assert updater.current().name == "0.1.1"
    assert value(config.watch.database) == "new"
    assert native.calls == ["probe", "doctor", "stop", "freeze", "backup", "install", "migrate", "start", "doctor", "probe", "start"]
    assert [row["step"] for row in updater.events] == ["check", "verify", "quiesce", "lock", "freeze", "backup", "install", "migrate", "switch", "start", "health"]
    assert json.loads((updater.policy.data / u.UPDATE_STATUS_DIR / u.STATUS).read_text(encoding="utf-8"))["value"]["last_update"]["result"] == "updated"
    assert json.loads((updater.policy.data / u.UPDATE_STATUS_DIR / u.STATUS).read_text(encoding="utf-8"))["value"]["last_check"]
    assert len((updater.policy.prefix / "update-audit.jsonl").read_text().splitlines()) == len(updater.events)


@pytest.mark.parametrize("rollback", [False, True])
def test_status_follows_checkpoints_until_archival(transaction, monkeypatch, rollback):
    from cvebeacon import update_transaction

    updater, native, _ = transaction
    monkeypatch.setattr(update_transaction, "installation_prefix", lambda: updater.policy.prefix)
    monkeypatch.setattr(u, "unsupported_reason", lambda: None)
    checkpoint = updater._checkpoint
    observed = []

    def observe(*args, **kwargs):
        checkpoint(*args, **kwargs)
        observed.append(u.transaction_status())

    monkeypatch.setattr(updater, "_checkpoint", observe)
    if rollback:
        native.failure = "migrate"
        with pytest.raises(u.UpdateError, match="previous release and state restored"):
            updater.apply("0.1.1")
    else:
        updater.apply("0.1.1")
    # A failed migration records its failure reason at the same step before rollback.
    ending = ["migrating", "restoring", "rollback-health"] if rollback else ["switching", "health"]
    assert [s["phase"] for s in observed] == ["quiescing", "snapshot", "installing", "migrating", *ending, "complete"]
    assert observed[-1]["result"] == ("rolled-back" if rollback else "updated")
    assert u.transaction_status()["phase"] is None


def test_update_failures_record_fixed_reason_in_status_and_audit(transaction):
    updater, native, config = transaction
    native.preflight = lambda venv: (_ for _ in ()).throw(
        u.UpdateError("crontab access details", reason_code="preflight-crontab-unreadable")
    )

    with pytest.raises(u.UpdateError):
        updater.apply("0.1.1")

    status = json.loads((config.config_path.parent / u.UPDATE_STATUS_DIR / u.STATUS).read_text(encoding="utf-8"))["value"]
    assert status["last_update"]["reason"] == "preflight-crontab-unreadable"
    audit = [json.loads(row) for row in (updater.policy.prefix / "update-audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert audit[-1]["reason"] == "preflight-crontab-unreadable"
    assert audit[-1]["step"] == "preflight" and audit[-1]["result"] == "failed"
    assert not any(entry["step"] == "check" for entry in audit)


def test_invalid_pending_recovery_record_has_a_fixed_failure_reason(transaction):
    updater, _, config = transaction
    journal = updater.policy.prefix / u.JOURNAL
    with journal.open("w", encoding="utf-8", newline="\n") as stream:
        stream.write("{")

    with pytest.raises(u.UpdateError):
        updater.apply("0.1.1")

    status = json.loads((config.config_path.parent / u.UPDATE_STATUS_DIR / u.STATUS).read_text(encoding="utf-8"))["value"]
    assert status["last_update"]["reason"] == "recovery-incomplete"
    audit = [json.loads(row) for row in (updater.policy.prefix / "update-audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert audit[-1]["step"] == "recovery" and audit[-1]["reason"] == "recovery-incomplete"


@pytest.mark.parametrize(
    ("phase", "failure", "reason"),
    [
        ("check", "check-network", "check-network"),
        ("verify", "verify-signature", "verify-signature"),
        ("backup", "backup-failed", "backup-failed"),
        ("backup", "backup-database-busy", "backup-database-busy"),
    ],
)
def test_update_failure_reasons_cover_check_signature_and_backup(transaction, phase, failure, reason):
    updater, native, config = transaction
    if phase == "check":
        updater.releases.check = lambda *args: (_ for _ in ()).throw(
            u.UpdateError("network detail", reason_code=failure)
        )
    elif phase == "verify":
        updater.releases.verify = lambda *args: (_ for _ in ()).throw(
            u.UpdateError("signature detail", reason_code=failure)
        )
    else:
        original = native.state
        def fail_backup(python, action, directory, manifest_hash=None):
            if action == "backup":
                raise u.UpdateError("database detail", reason_code=failure)
            return original(python, action, directory, manifest_hash)
        native.state = fail_backup

    if phase == "backup":
        with pytest.raises(u.UpdateError, match="previous release and state restored"):
            updater.apply("0.1.1")
    else:
        with pytest.raises(u.UpdateError):
            updater.apply("0.1.1")

    status = json.loads((config.config_path.parent / u.UPDATE_STATUS_DIR / u.STATUS).read_text(encoding="utf-8"))["value"]
    assert status["last_update"]["reason"] == reason
    audit = [json.loads(row) for row in (updater.policy.prefix / "update-audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert any(entry.get("reason") == reason for entry in audit)


def test_update_locks_and_stops_dashboard_before_starting_snapshot(transaction):
    updater, native, _ = transaction
    acquired = []
    timeline = []
    acquire = native.acquire_lock
    state = native.state
    freeze = native.freeze

    def tracked_acquire(lock):
        result = acquire(lock)
        if result:
            acquired.append(lock)
        return result

    def tracked_freeze(units):
        assert len(acquired) == 2  # config writer lock and the state run lock
        timeline.append("freeze")
        return freeze(units)

    def tracked_state(python, action, directory, manifest_hash=None):
        if action == "backup":
            assert timeline == ["freeze"]
            timeline.append("backup")
        return state(python, action, directory, manifest_hash)

    native.acquire_lock = tracked_acquire
    native.freeze = tracked_freeze
    native.state = tracked_state

    assert updater.apply("0.1.1")["result"] == "updated"
    assert timeline == ["freeze", "backup"]


@pytest.mark.parametrize("failure", ["migrate", "doctor", "health"])
def test_failure_restores_all_databases_config_and_old_link(transaction, failure):
    updater, native, config = transaction
    before = config.config_path.read_bytes()
    native.failure = failure
    with pytest.raises(u.UpdateError, match="previous release and state restored"):
        updater.apply("0.1.1")
    assert updater.current().name == "0.1.0"
    assert config.config_path.read_bytes() == before
    for path in (config.watch.database, config.database_path, config.watch.users_database, config.config_path.parent / "extra.sqlite3"):
        assert value(path) == "old"
    assert not (config.config_path.parent / "new.sqlite3").exists()
    assert native.calls[-5:] == ["verify_restore", "start", "doctor", "probe", "start"]
    result = json.loads((updater.policy.prefix / "update-result.json").read_text(encoding="utf-8"))
    assert result["result"] == "rolled-back"
    expected = {"migrate": "migrate-failed", "doctor": "doctor-failed", "health": "probe-unhealthy"}[failure]
    assert result["reason"] == expected
    status = json.loads((updater.policy.data / u.UPDATE_STATUS_DIR / u.STATUS).read_text(encoding="utf-8"))["value"]
    assert status["last_update"]["reason"] == expected
    audit = [json.loads(row) for row in (updater.policy.prefix / "update-audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert any(event.get("reason") == expected and event["result"] == "failed" for event in audit)


def test_privileged_request_rechecks_signature_and_ignores_advisory_status(transaction, signed):
    updater, native, config = transaction
    u.atomic_json(config.watch.database.parent / u.STATUS, {"available": "0.1.1", "verified": True})
    u.atomic_json(config.watch.database.parent / u.REQUEST, {"version": "0.1.1", "user": "forged", "time": u.stamp()})
    signed[1]["SHA256SUMS.sig"] = b"bad signature"
    with pytest.raises(u.UpdateError, match="signature"):
        updater.apply(from_request=True)
    assert not (config.watch.database.parent / u.REQUEST).exists()
    assert native.calls == []
    assert updater.current().name == "0.1.0"
    assert json.loads((updater.policy.prefix / "update-result.json").read_text())["result"] == "refused"


def test_invalid_request_is_consumed_once(transaction):
    updater, _, config = transaction
    (config.watch.database.parent / u.REQUEST).write_bytes(b"x" * 1025)
    with pytest.raises(u.UpdateError):
        updater.apply(from_request=True)
    assert not (config.watch.database.parent / u.REQUEST).exists()


def test_update_waits_for_run_lock_without_killing_the_holder(transaction, monkeypatch):
    updater, native, config = transaction
    lock = RunLock(config.watch.database.parent / u.LOCK_NAME)
    stop = native.stop

    def hold_after_check(units):
        stop(units)
        assert lock.acquire()

    monkeypatch.setattr(native, "stop", hold_after_check)
    slept = []

    def release(seconds):
        slept.append(seconds)
        assert native.calls[-1] == "stop" and "backup" not in native.calls
        lock.release()
    monkeypatch.setattr(u, "time", SimpleNamespace(monotonic=time.monotonic, sleep=release))
    updater.apply("0.1.1")
    assert slept == [0.1]


def test_concurrent_update_is_refused_without_replacing_the_journal(transaction):
    updater, _, config = transaction
    with RunLock(updater.policy.prefix / "update.lock"):
        with pytest.raises(RunInProgress):
            updater.apply("0.1.1")
    assert not (updater.policy.prefix / "update-journal.json").exists()
    status = u.read_status(config)
    assert status["last_attempt"]["reason"] == "update-busy"
    assert "last_update" not in status


def test_switch_replaces_existing_link_atomically(tmp_path, monkeypatch):
    (tmp_path / "releases/0.1.0").mkdir(parents=True)
    (tmp_path / "releases/0.1.1").mkdir(parents=True)
    u.switch(tmp_path, tmp_path / "releases/0.1.0")
    original = os.replace
    def inspect(source, destination):
        assert (tmp_path / "current").resolve().name == "0.1.0"
        assert Path(source).resolve().name == "0.1.1"
        return original(source, destination)
    monkeypatch.setattr(os, "replace", inspect)
    u.switch(tmp_path, tmp_path / "releases/0.1.1")
    assert (tmp_path / "current").resolve().name == "0.1.1"


def test_adopt_preserves_absolute_venv_path(transaction):
    updater, native, _ = transaction
    prefix = updater.policy.prefix
    (prefix / "current").unlink()
    (prefix / "releases/0.1.0/.venv").rmdir()
    (prefix / "releases/0.1.0").rmdir()
    (prefix / ".venv").mkdir()
    assert updater.adopt() == {"result": "adopted", "version": "0.1.0"}
    assert updater.current().joinpath(".venv").resolve() == prefix / ".venv"
    with pytest.raises(u.UpdateError, match="already"):
        updater.adopt()


@pytest.mark.parametrize("extra", [
    pytest.param("", id="default-directory"),
    pytest.param('[backup]\ndirectory = "archives"\n', id="custom-directory"),
])
def test_update_snapshot_and_restore_leave_a_verified_backup_unchanged(tmp_path, extra):
    config = write_config(tmp_path, inventory=False, extra=extra)
    StateStore(config.database_path).initialize()
    WatchStore(config.watch.database).initialize()
    created = backup.create(config, created_by="tester")
    assert backup.verify(config, created.id).id == created.id

    snapshot = tmp_path.parent / (tmp_path.name + "-update-snapshot")
    snapshot.mkdir()
    update_state.backup(config, tmp_path, snapshot)
    update_state.restore(config, tmp_path, snapshot)
    update_state.verify_restore(config, tmp_path, snapshot)

    assert backup.verify(config, created.id).id == created.id


@pytest.mark.parametrize("case, relative", [
    ("backup-node", "backup-node/dashboard-jobs/dashboard-jobs.db"),
    ("backup", "backup/live.db"),
    ("manifest", "archive/live.db"),
    ("config-and-db", "tenant/1.db"),
])
def test_update_snapshot_and_restore_cover_databases_in_backup_looking_folders(
        tmp_path, case, relative):
    config = write_config(tmp_path, inventory=False)
    StateStore(config.database_path).initialize()
    WatchStore(config.watch.database).initialize()
    live = tmp_path / relative
    live.parent.mkdir(parents=True)
    if case == "manifest":
        (live.parent / "manifest.json").write_text(
            json.dumps({"unrelated": True}), encoding="utf-8")
    if case == "config-and-db":
        (live.parent / "config.toml").write_text("# unrelated\n", encoding="utf-8")
    with sqlite3.connect(live) as db:
        db.execute("CREATE TABLE sentinel(value)")
        db.execute("INSERT INTO sentinel VALUES ('live')")

    snapshot = tmp_path.parent / (tmp_path.name + "-update-snapshot")
    snapshot.mkdir()
    update_state.backup(config, tmp_path, snapshot)
    manifest = json.loads((snapshot / "manifest.json").read_text(encoding="utf-8"))
    assert relative in {row["path"] for row in manifest["databases"]}

    with sqlite3.connect(live) as db:
        db.execute("UPDATE sentinel SET value='AFTER-MUTATION'")
    update_state.restore(config, tmp_path, snapshot)
    assert value(live) == "live"
    update_state.verify_restore(config, tmp_path, snapshot)


def test_update_discovery_never_opens_or_counts_the_client_archive(tmp_path, monkeypatch):
    config = write_config(tmp_path, inventory=False)
    StateStore(config.database_path).initialize()
    WatchStore(config.watch.database).initialize()
    archive = config.inventory_directory / ".archive" / (
        "a" * 64 + "-20260101T120000000000Z")
    archive.mkdir(parents=True)
    with sqlite3.connect(archive / "archived.db") as db:
        db.execute("CREATE TABLE archived(value)")
    for index in range(20):
        (archive / f"filler-{index}").write_bytes(b"not a database")
    (archive / "link").symlink_to(tmp_path / "outside")
    monkeypatch.setattr(update_state, "MAX_ENTRIES", 10)

    found = update_state.databases(config, tmp_path)

    assert (archive / "archived.db").resolve() not in found
    assert all(not path.is_relative_to(archive.resolve()) for path in found)


def _client_archive(config, name="Example client", *, complete=False):
    key = client_key(name)
    folder = config.inventory_directory / ".archive" / f"{key}-20260101T120000000000Z"
    private_directory(folder, owner_only=True)
    manifest = {
        "version": 1, "client_key": key, "client": name,
        "created_at": "2026-01-01T12:00:00+00:00", "created_by": "admin",
        "files": [f"{key}.json", f"{key}.client"],
    }
    (folder / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8", newline="\n")
    (folder / f"{key}.json").write_bytes(b"ARCHIVED")
    if complete:
        (folder / f"{key}.client").write_bytes(b"ARCHIVED")
    return folder


def _inventory_tree(config):
    directory = config.inventory_directory
    return {
        path.relative_to(directory).as_posix(): path.read_bytes()
        for path in sorted(directory.rglob("*")) if path.is_file()
    }


@pytest.mark.parametrize("complete", [True, False])
def test_update_restore_never_refuses_an_archive_and_leaves_it_untouched(tmp_path, complete):
    config = write_config(tmp_path, inventory=False)
    StateStore(config.database_path).initialize()
    WatchStore(config.watch.database).initialize()
    snapshot = tmp_path.parent / (tmp_path.name + "-update-snapshot")
    snapshot.mkdir()
    update_state.backup(config, tmp_path, snapshot)
    folder = _client_archive(config, complete=complete)
    before = _inventory_tree(config)

    update_state.restore(config, tmp_path, snapshot)
    update_state.verify_restore(config, tmp_path, snapshot)

    assert _inventory_tree(config) == before
    assert folder.exists()


def test_end_to_end_rollback_completes_with_no_client_archive(transaction):
    updater, native, config = transaction
    native.failure = "migrate"
    with pytest.raises(u.UpdateError, match="previous release and state restored"):
        updater.apply("0.1.1")
    assert updater.current().name == "0.1.0"
    assert value(config.watch.database) == "old"
    assert not (config.inventory_directory / ".archive").exists()


def test_failing_health_check_refuses_the_update_while_the_dashboard_runs(transaction, monkeypatch):
    updater, native, config = transaction

    def command(release, command):
        native.calls.append(command)
        raise u.UpdateError("update subprocess failed (details withheld)")

    monkeypatch.setattr(native, "command", command)
    with pytest.raises(u.UpdateError):
        updater.apply("0.1.1")
    # A rollback would need the same check, so nothing may stop or change.
    assert native.calls == ["probe", "doctor"]
    assert u.read_record(updater.policy.prefix) is None
    assert updater.current().name == "0.1.0"
    result = json.loads((updater.policy.prefix / "update-result.json").read_text(encoding="utf-8"))
    assert (result["result"], result["reason"]) == ("refused", "preflight-doctor")


def test_archive_that_becomes_unfinished_after_preflight_aborts_before_the_snapshot(
        transaction, monkeypatch):
    updater, native, config = transaction
    key = client_key("Example client")
    name = f"{key}-20260101T120000000000Z"
    message = (f"A delete or restore of a client is unfinished: {name}. Run "
               f"`cvebeacon inventory restore-client {name}` first.")
    checks = []

    def check():
        checks.append(True)
        if len(checks) > 1:
            raise u.UpdateError(message, reason_code="preflight-unfinished-client-archive")

    native.unfinished_client_archive = check
    private_directory(config.inventory_directory, owner_only=True)
    (config.inventory_directory / f"{key}.json").write_bytes(b"LIVE")
    before_config = config.config_path.read_bytes()
    before_inventory = _inventory_tree(config)
    phases = []
    checkpoint = updater._checkpoint

    def record_checkpoint(phase, **fields):
        phases.append(phase)
        return checkpoint(phase, **fields)

    monkeypatch.setattr(updater, "_checkpoint", record_checkpoint)

    with pytest.raises(u.UpdateError, match="previous release and state restored"):
        updater.apply("0.1.1")

    assert len(checks) == 2
    assert "snapshot" not in phases
    assert "backup" not in native.calls and "install" not in native.calls
    assert updater.current().name == "0.1.0"
    assert config.config_path.read_bytes() == before_config
    assert _inventory_tree(config) == before_inventory
    assert value(config.watch.database) == "old"
    assert native.calls == ["probe", "doctor", "stop", "stop", "freeze", "start", "doctor", "probe", "start"]
    result = json.loads((updater.policy.prefix / "update-result.json").read_text(encoding="utf-8"))
    assert result["result"] == "rolled-back"
    assert result["reason"] == "preflight-unfinished-client-archive"


def test_update_restore_refuses_a_snapshot_database_inside_the_client_archive(tmp_path):
    config = write_config(tmp_path, inventory=False)
    StateStore(config.database_path).initialize()
    WatchStore(config.watch.database).initialize()
    snapshot = tmp_path.parent / (tmp_path.name + "-update-snapshot")
    snapshot.mkdir()
    update_state.backup(config, tmp_path, snapshot)
    value = json.loads((snapshot / "manifest.json").read_text(encoding="utf-8"))
    row = next(item for item in value["databases"] if item["exists"])
    row["path"] = ("inventories/.archive/" + "a" * 64
                   + "-20260101T120000000000Z/state.db")
    (snapshot / "manifest.json").write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(update_state.SnapshotError, match="client archive"):
        update_state.restore(config, tmp_path, snapshot)
    assert not (tmp_path / row["path"]).exists()


def test_configured_databases_inside_a_backup_named_folder_are_still_validated(tmp_path):
    config = write_config(tmp_path, inventory=False)
    folder = tmp_path / "backup-node"
    folder.mkdir()
    config = replace(config, database_path=folder / "state.db",
                     watch=replace(config.watch, database=folder / "watch.db"))
    config.database_path.write_bytes(b"not a sqlite database")
    with pytest.raises(update_state.SnapshotError, match="not SQLite"):
        update_state.databases(config, tmp_path)


def test_sqlite_online_backup_includes_committed_wal_and_private_accounts(tmp_path):
    config = write_config(tmp_path, inventory=False)
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    with sqlite3.connect(config.watch.database) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE sentinel(value)")
        db.execute("INSERT INTO sentinel VALUES ('wal data')")
        db.commit()
        update_state.backup(config, tmp_path, snapshot)
    row = next(r for r in json.loads((snapshot / "manifest.json").read_text())["databases"] if r["path"] == "watch.db")
    assert value(snapshot / row["backup"]) == "wal data"
    assert (snapshot / row["backup"]).stat().st_mode & 0o077 == 0


def test_sqlite_online_backup_copies_while_a_reader_connection_is_open(tmp_path):
    config = write_config(tmp_path, inventory=False)
    with sqlite3.connect(config.watch.database) as db:
        db.execute("CREATE TABLE sentinel(value)")
        db.execute("INSERT INTO sentinel VALUES ('reader-safe')")
    reader = sqlite3.connect(config.watch.database)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM sentinel").fetchall()
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    try:
        update_state.backup(config, tmp_path, snapshot)
    finally:
        reader.close()
    row = next(r for r in json.loads((snapshot / "manifest.json").read_text(encoding="utf-8"))["databases"]
               if r["path"] == "watch.db")
    assert value(snapshot / row["backup"]) == "reader-safe"


def test_sqlite_backup_stops_after_the_bounded_busy_wait(tmp_path):
    source, destination = tmp_path / "live.db", tmp_path / "copy.db"
    with sqlite3.connect(source) as db:
        db.execute("CREATE TABLE sentinel(value)")
    writer = sqlite3.connect(source)
    writer.execute("BEGIN EXCLUSIVE")
    writer.execute("INSERT INTO sentinel VALUES ('locked')")
    started = time.monotonic()
    try:
        with pytest.raises(update_state.BackupDatabaseBusy):
            update_state._copy_sqlite_bounded(source, destination, wait_seconds=0.15)
        assert time.monotonic() - started < 3
    finally:
        writer.rollback()
        writer.close()


def test_busy_backup_worker_exit_is_reported_as_a_fixed_reason(tmp_path):
    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path, tmp_path / "config", tmp_path, "service")
    calls = []
    native.run = lambda args, **kwargs: (calls.append((args, kwargs)) or subprocess.CompletedProcess(args, 75, b"", b""))

    with pytest.raises(u.UpdateError) as error:
        native.state(tmp_path / "python", "backup", tmp_path / "snapshot")

    assert error.value.reason_code == "backup-database-busy"
    assert calls[0][1]["accepted"] == (0, 75) and calls[0][1]["completed"] is True


@pytest.mark.parametrize("code", [sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_BUSY_SNAPSHOT])
def test_update_state_only_confirms_sqlite_contention_after_the_wait(code, monkeypatch):
    error = sqlite3.OperationalError("private database detail")
    error.sqlite_errorcode = code
    now = [0.0]
    monkeypatch.setattr(update_state.time, "monotonic", lambda: now[0])

    def blocked():
        now[0] += 0.1
        raise error

    monkeypatch.setattr(update_state.time, "sleep", lambda seconds: None)
    with pytest.raises(update_state.BackupDatabaseBusy):
        update_state._BusyWait(0.2).run(blocked)
    assert now[0] > 0.2
    with pytest.raises(sqlite3.OperationalError):
        update_state._BusyWait(0.2).run(
            lambda: (_ for _ in ()).throw(sqlite3.OperationalError("private database detail"))
        )


def test_backup_refuses_external_database_or_symlink(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    config = write_config(data, inventory=False)
    outside = tmp_path / "outside"
    outside.write_bytes(b"sensitive")
    (data / "linked").symlink_to(outside)
    with pytest.raises(update_state.SnapshotError, match="symbolic"):
        update_state.databases(config, data)
    (data / "linked").unlink()
    with pytest.raises(update_state.SnapshotError, match="inside"):
        update_state.databases(replace(config, database_path=outside), data)


def test_native_install_is_offline_binary_only_and_preserves_optional_packages(tmp_path):
    native = object.__new__(u.Native)
    calls = []
    native.run = lambda args, **kwargs: calls.append([str(a) for a in args])
    native.install(tmp_path / ".venv", tmp_path / "verified", list(u.PACKAGES), "0.1.1")
    pip = calls[2]
    assert "--no-index" in pip and "--only-binary=:all:" in pip and "--isolated" in pip
    assert pip[-3:] == [name + "==0.1.1" for name in u.PACKAGES]
    assert all("https://" not in a for row in calls for a in row)


def test_wheel_metadata_cannot_request_unverified_urls(tmp_path):
    path = tmp_path / "cvebeacon-0.1.1-py3-none-any.whl"
    path.write_bytes(wheel_bytes("cvebeacon", "0.1.1", ["dependency @ https://example.com/unverified.whl"]))
    with pytest.raises(u.UpdateError, match="direct URL"):
        u.validate_wheel(path)


def test_wheel_with_vendored_dist_info_uses_its_own_metadata(tmp_path):
    path = tmp_path / "tool-1.0-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("tool-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: tool\nVersion: 1.0\n")
        archive.writestr("tool/_vendor/helper-2.0.dist-info/METADATA",
                         "Metadata-Version: 2.1\nName: helper\nVersion: 2.0\n")
    u.validate_wheel(path)
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("other-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: other\nVersion: 1.0\n")
    with pytest.raises(u.UpdateError):
        u.validate_wheel(path)


def test_policy_refuses_unprivileged_apply_and_unprotected_code(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    with pytest.raises(u.UpdateError, match="sudo"):
        u.Policy.read(tmp_path / "policy")
    with pytest.raises(u.UpdateError, match="administrator-owned"):
        u.protected(tmp_path, directory=True)


def test_restore_worker_recovers_a_config_corrupted_by_migration(tmp_path):
    import sys
    data = tmp_path / "data"
    data.mkdir()
    config = write_config(data, inventory=False)
    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    original = config.config_path.read_bytes()
    update_state.backup(config, data, snapshot)
    config.config_path.write_text("invalid = [")
    result = subprocess.run([sys.executable, "-m", "cvebeacon.update_state", "restore", str(config.config_path), str(data), str(snapshot)], capture_output=True)
    assert result.returncode == 0
    assert config.config_path.read_bytes() == original


def test_native_stop_waits_for_running_sync_and_never_stops_it(tmp_path, monkeypatch):
    native = object.__new__(u.Native)
    native.policy = u.Policy(tmp_path, tmp_path / "config", tmp_path, "service")
    checks = iter([True, False])
    native.active = lambda unit: next(checks)
    calls, sleeps = [], []
    native.run = lambda args: calls.append(args)
    monkeypatch.setattr(u.time, "sleep", lambda seconds: sleeps.append(seconds))
    native.stop(native.policy.units)
    assert sleeps == [1]
    assert calls == [["systemctl", "stop", "cvebeacon.timer"]]


def test_backup_retention_keeps_newest_snapshots(transaction):
    updater, _, _ = transaction
    root = updater.policy.prefix / "backups"
    root.mkdir()
    for index in range(10):
        path = root / str(index).zfill(2)
        path.mkdir()
        (path / "private").write_text("snapshot")
    updater._retain()
    assert sorted(p.name for p in root.iterdir()) == [str(index).zfill(2) for index in range(3, 10)]


def test_oversized_api_and_assets_are_refused(signed, tmp_path):
    remote, files, _, signers, _ = signed
    release = remote.check("0.1.0")
    files["SHA256SUMS.sig"] = b"x" * 16385
    with pytest.raises(u.UpdateError, match="size limit"):
        remote.verify(release, tmp_path, signers)


@pytest.mark.parametrize("url", ["http://127.0.0.1/asset", "https://example.com/asset", "https://release-assets.githubusercontent.com:invalid/asset", "https://attacker@objects.githubusercontent.com/asset"])
def test_untrusted_redirects_are_refused(tmp_path, url):
    client = HttpClient(HttpConfig(retries=0), client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(302, headers={"Location": url}))))
    remote = u.Releases(UpdateConfig(enabled=True), client)
    # The HTTP client's own parser can reject a malformed Location first.
    with pytest.raises(u.UpdateError, match="unsafe|release request failed"):
        remote.download(u.Release("0.1.1", "", ()), "artifact.whl", tmp_path / "asset", 1024)
    assert client.requests == 1
    assert not (tmp_path / "asset").exists()


def test_retention_refuses_a_redirected_backup_root(transaction, tmp_path, monkeypatch):
    updater, _, _ = transaction
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "first").mkdir()
    (outside / "second").mkdir()
    (updater.policy.prefix / "backups").symlink_to(outside, target_is_directory=True)
    def guard(path, **kwargs):
        if Path(path).is_symlink():
            raise u.UpdateError("unsafe backup root")
        return path
    monkeypatch.setattr(u, "protected", guard)
    with pytest.raises(u.UpdateError, match="unsafe backup root"):
        updater._retain()
    assert (outside / "first").is_dir() and (outside / "second").is_dir()


def test_dashboard_children_are_not_stopped_before_run_locks(transaction, monkeypatch):
    updater, native, config = transaction
    held = RunLock(config.watch.database.parent / u.LOCK_NAME)
    stop = native.stop

    def hold_after_check(units):
        stop(units)
        assert held.acquire()

    monkeypatch.setattr(native, "stop", hold_after_check)
    waits = []

    def finish_sync(seconds):
        waits.append(seconds)
        assert native.calls[-1] == "stop" and "freeze" not in native.calls
        held.release()
    monkeypatch.setattr(u, "time", SimpleNamespace(monotonic=time.monotonic, sleep=finish_sync))
    def freeze(units):
        probe = RunLock(config.watch.database.parent / u.LOCK_NAME)
        assert not probe.acquire()
        native.calls.append("freeze")
    native.freeze = freeze
    updater.apply("0.1.1")
    assert waits == [0.1] and "freeze" in native.calls
