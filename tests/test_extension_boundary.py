"""Standalone core remains independent of optional inventory producers."""

import ast
from pathlib import Path
import tomllib

from cvebeacon.inventory import load_inventory, validate_records
from cvebeacon.config import InventoryConfig
import json
import pytest
from cvebeacon.errors import InventoryValidationError


@pytest.mark.parametrize("state", ["absent", "unrelated", "complete", "partial", "mismatch", "inconsistent",
                                   "damaged", "missing_contract", "status_only", "oversize", "link"])
def test_configured_snapshot_checks_the_bytes_used_for_a_scan(tmp_path, state):
    import hashlib

    path = tmp_path / "inventory.json"
    data = b'[{"asset_id":"a","purl":"pkg:pypi/example@1"}]\r\n'
    path.write_bytes(data)
    sidecar = tmp_path / "inventory.json.manifest.json"
    manifest = dict(contract="cvebeacon.inventory.v1", collector="merge", source_id="automation-merged",
                    collector_version="0.7.0", generated_at="2025-01-02T00:00:00+00:00",
                    observed_at="2025-01-01T00:00:00+00:00", record_count=1,
                    status="success", omissions=[], sha256=hashlib.sha256(data).hexdigest())
    if state == "unrelated":
        manifest = {"contract": "unrelated-format"}
    if state == "partial":
        manifest.update(status="partial", omissions=["office"])
    if state == "mismatch":
        manifest["sha256"] = hashlib.sha256(data.strip()).hexdigest()
    if state == "inconsistent":
        manifest["omissions"] = ["office"]
    if state == "missing_contract":
        manifest = {"status": "partial", "omissions": ["office"]}
    if state == "status_only":
        manifest = {"status": "partial"}
    if state == "link":
        try:
            sidecar.symlink_to(path)
        except OSError:
            pytest.skip("symlinks are unavailable")
    elif state != "absent":
        sidecar.write_bytes({"damaged": b"{", "oversize": b" " * 65537}.get(state, json.dumps(manifest).encode()))
    warnings = []
    if state in ("mismatch", "inconsistent", "damaged", "missing_contract", "status_only", "oversize", "link"):
        with pytest.raises(InventoryValidationError, match="manifest"):
            load_inventory(InventoryConfig(path), managed_warnings=warnings)
        return
    assert len(load_inventory(InventoryConfig(path), managed_warnings=warnings)) == 1
    assert bool(warnings) is (state == "partial")


@pytest.mark.parametrize("restored", [None, "different", "same"])
def test_buffered_inventory_cannot_outlive_a_rolled_back_publication(tmp_path, monkeypatch, restored):
    from cvebeacon import web_inventory
    from test_web_inventory import snapshot

    path = snapshot(tmp_path / "input", partial=True)
    data = path.read_bytes()
    sidecar = path.with_name(path.name + ".manifest.json")
    original = web_inventory.configured_snapshot_partial

    def rollback(source, buffered, count):
        assert buffered == data
        if restored is None:
            path.unlink()
        elif restored == "different":
            path.write_bytes(b'[]')
        sidecar.unlink()
        return original(source, buffered, count)

    monkeypatch.setattr(web_inventory, "configured_snapshot_partial", rollback)
    with pytest.raises(InventoryValidationError, match="changed"):
        load_inventory(InventoryConfig(path), managed_warnings=[])


def test_core_has_no_extension_import_or_dependency():
    root = Path(__file__).parents[1]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert not any("extension" in item or "kubernetes" in item or "cyclonedx" in item or "spdx" in item
                   for item in project["project"]["dependencies"])
    for path in (root / "src" / "cvebeacon").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            modules = [alias.name for alias in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            assert not any(name.startswith(("cvebeacon_extensions", "kubernetes", "cyclonedx", "spdx")) for name in modules)


@pytest.mark.parametrize("rows", [
    [dict(asset_id="a", vendor="Acme", product="Widget", version="01.0")],
    [dict(asset_id="a", purl="pkg:pypi/Requests@2.0")],
    [dict(asset_id="a", purl="pkg:pypi/example@1", version="2")],
    [dict(asset_id="a", vendor="Acme", product="Widget", version=1)],
    [dict(asset_id="a", purl="pkg:pypi/example@1"), dict(asset_id="A", purl="pkg:pypi/example@1")],
    [],
])
def test_public_validator_matches_file_path(tmp_path, rows):
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(rows), encoding="utf-8")
    try:
        loaded = load_inventory(InventoryConfig(path))
    except InventoryValidationError:
        with pytest.raises(InventoryValidationError):
            validate_records(rows)
    else:
        assert loaded == validate_records(rows)
