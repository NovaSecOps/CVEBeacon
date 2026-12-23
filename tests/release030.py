"""Offline v0.3.0 backup fixture. Reconstruct the public release modules from source lines.
Each tuple gives the start and end line indices to replace, then the original release text.
The release files are checked against the tag before import in a separate interpreter.
"""

from hashlib import sha256
from pathlib import Path


def build_release(directory):
    source = Path(__file__).resolve().parents[1] / "src" / "cvebeacon"
    for filename, digest, changes in MODULES:
        lines = (source / filename).read_text(encoding="utf-8").splitlines(True)
        for start, stop, original in reversed(changes):
            lines[start:stop] = [original]
        data = "".join(lines).encode()
        assert sha256(data).hexdigest() == digest, filename
        path = directory / "cvebeacon" / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


MODULES = [
    ('__init__.py', 'efcd8b4c1d00d075d8fb4fe02b821c0978926bd6e3a7bb02833e5a56fa5408ae', [
    ]),
    ('applicability.py', '4624fe2f36d5902a4efd1bb0f997ddb0170cb894606de79a3a6c0d7c33899494', [
    ]),
    ('backup.py', '6507f2c67a2c97241df7a06e4f411771e0d18eb7c6779dcc142ed7c0f53a328f', [
        (14, 15, ''),
        (22, 24, 'from contextlib import closing, contextmanager\nfrom dataclasses import dataclass, field\n'),
        (28, 33, ''),
        (42, 43, 'from .publication import replace_file\n'),
        (48, 49, '    sync_directory,\n'),
        (58, 59, ''),
        (61, 68, ''),
        (76, 76, '\n\ndef _sync_directory(path: Path) -> None:\n    if os.name == "nt":\n        return  # The updater keeps its original POSIX directory-sync contract.\n    sync_directory(path)\n'),
        (87, 90, ''),
        (93, 97, ''),
        (109, 121, '    if config.backup.directory is not None:\n        return Path(config.backup.directory)\n    return Path(config.database_path).parent / "backups"\n'),
        (175, 176, 'def _configured_databases(config: AppConfig) -> list[tuple[Path, str | None, bool]]:\n'),
        (177, 181, '        (Path(config.database_path), "state", True),\n        (Path(config.watch.database), "watch", True),\n        (Path(config.watch.users_database), "users", True),\n        (jobs_database(config), "jobs", True),\n'),
        (184, 196, 'def _sqlite_files(root: Path, excluded: Path) -> set[Path]:\n'),
        (201, 202, ''),
        (207, 209, '            if not (here / name).is_symlink()\n'),
        (218, 221, ''),
        (275, 278, '    if "manifest.json" in names:\n        return True\n    if "config.toml" in names and any(DATABASE_FILE.fullmatch(name) for name in names):\n        return True\n    manifest_path = path / BACKUP_MANIFEST\n    if not manifest_path.exists():\n        return False\n    try:\n        with manifest_path.open("rb") as stream:\n            raw = stream.read(65536)\n        value = json.loads(raw, object_pairs_hook=_unique_pairs)\n    except (OSError, ValueError, UnicodeError):\n        return False\n    return (isinstance(value, dict) and value.get("version") == 1\n            and value.get("id") == path.name\n            and isinstance(value.get("databases"), list))\n'),
        (290, 398, ''),
        (399, 401, '            extra_databases=(), extra_secret_paths=()) -> Backup:\n'),
        (403, 405, '    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")\n    identifier = stamp\n    suffix = 0\n    while (root / identifier).exists() or (root / identifier).is_symlink():\n        suffix += 1\n        identifier = f"{stamp}-{suffix}"\n    destination = root / identifier\n    private_directory(destination, owner_only=True)\n'),
        (406, 406, '    excluded = root\n'),
        (410, 411, ''),
        (414, 416, '        targets: list[tuple[Path, str | None, bool]] = []\n        for path, role, required in configured:\n'),
        (420, 421, '            targets.append((path, role, required))\n'),
        (422, 433, '        for path in sorted(_sqlite_files(data, excluded)):\n'),
        (436, 437, '            targets.append((path, None, False))\n'),
        (442, 443, '            targets.append((path, None, False))\n'),
        (446, 447, '        for index, (path, role, _required) in enumerate(targets):\n'),
        (457, 459, '                copy_sqlite(path, target)\n'),
        (476, 477, ''),
        (490, 491, ''),
        (500, 503, '                target.parent.mkdir(mode=0o700, exist_ok=True)\n'),
        (516, 542, '        manifest = {\n            "version": 1,\n            "id": identifier,\n            "created_at": created_at,\n            "created_by": created_by,\n            "include_secrets": include_secrets,\n            "schema_versions": schema_versions,\n            "databases": entries,\n            "config": config_entry,\n            "secrets": secret_entries,\n            "skipped_secrets": skipped_secrets,\n            "files": files,\n            "total_size": sum(item["size"] for item in files),\n        }\n        _write_manifest(destination, manifest)\n'),
        (543, 569, '        _sync_directory(root)\n'),
        (570, 573, '        shutil.rmtree(destination, ignore_errors=True)\n'),
        (574, 578, '    return _backup(identifier, destination, manifest)\n'),
        (598, 605, ''),
        (606, 607, ''),
        (610, 612, '        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:\n            json.dump(manifest, stream, ensure_ascii=True, sort_keys=True)\n'),
        (614, 615, '        os.replace(temporary, destination / BACKUP_MANIFEST)\n'),
        (623, 636, ''),
        (644, 647, ''),
        (649, 651, ''),
        (673, 679, 'def list_backups(config: AppConfig) -> list[Backup]:\n'),
        (684, 690, '        names = sorted((path.name for path in root.iterdir() if path.is_dir() and not path.is_symlink()), reverse=True)\n'),
        (693, 693, '        if not BACKUP_ID.fullmatch(name):\n            continue\n'),
        (694, 697, '            manifest = _load_manifest(root / name)\n        except BackupError as exc:\n'),
        (698, 699, '                                 valid=False, error=str(exc)))\n'),
        (700, 706, '        result.append(_backup(name, root / name, manifest))\n'),
        (739, 740, 'def _load_manifest(source: Path) -> dict:\n'),
        (741, 743, '    if manifest.get("version") != 1 or manifest.get("id") != source.name:\n'),
        (744, 748, ''),
        (800, 801, '    if not isinstance(secrets, list):\n'),
        (825, 850, ''),
        (875, 876, 'def _verify(config: AppConfig, backup_id: str) -> tuple[Backup, dict]:\n'),
        (878, 882, ''),
        (883, 885, ''),
        (888, 890, '        except OSError:\n            raise BackupError(f"backup file is missing: {row[\'name\']}") from None\n'),
        (900, 902, '        except (SnapshotError, sqlite3.Error, OSError):\n            raise BackupError(f"backup database is not a valid SQLite snapshot: {row[\'backup\']}") from None\n'),
        (907, 913, ''),
        (939, 947, 'def _failure(operation: str, exc: BaseException) -> BackupError:\n    return BackupError(f"{operation} failed ({type(exc).__name__})")\n'),
        (949, 971, 'def create(config: AppConfig, *, include_secrets: bool = False, created_by: str = "cli") -> Backup:\n'),
        (973, 989, '            return _create(config, include_secrets=include_secrets, created_by=created_by)\n    except BackupError:\n        raise\n    except (CVEBeaconError, OSError, sqlite3.Error, shutil.Error) as exc:\n'),
        (1045, 1051, ''),
        (1064, 1067, '            directory = tempfile.TemporaryDirectory(prefix=".backup-validate-", dir=base)\n'),
        (1069, 1071, '                staged = Path(directory.name) / str(index)\n'),
        (1080, 1081, '        descriptor, name = tempfile.mkstemp(prefix=".backup-config-", dir=base)\n        validation = Path(name)\n'),
        (1086, 1087, '        restored = load_config(validation)\n'),
        (1088, 1089, '    except (CVEBeaconError, OSError, ValueError, UnicodeError):\n'),
        (1090, 1093, '            directory.cleanup()\n'),
        (1101, 1103, '    configured = {path.expanduser().resolve() for path, _, _ in _configured_databases(config)}\n    secrets = set(_secret_files(config))\n'),
        (1115, 1116, '                      validation_copies: dict[Path, Path]) -> None:\n'),
        (1125, 1132, '    for row in manifest["databases"]:\n        if not row["exists"]:\n            continue\n'),
        (1141, 1152, '        if not (_inside(target, current_data) or _inside(target, restored_data)\n                or target in current_configured or target in restored_configured):\n'),
        (1155, 1183, '    for row in manifest["secrets"]:\n        raw = Path(row["path"])\n        if raw.is_symlink():\n            raise BackupError("restore target must not be a symbolic link")\n        target = raw.resolve()\n        if target in seen:\n            raise BackupError("backup contains duplicate restore targets")\n        seen.add(target)\n        if _inside(target, backup_directory):\n            raise BackupError("restore target must not be inside the backup store")\n        if not (_inside(target, current_data) or _inside(target, restored_data)\n                or target in current_secrets or target in restored_secrets):\n            raise BackupError("restore target is outside the configured secret files")\n        if target.exists() and not target.is_file():\n            raise BackupError("restore target is not a regular file")\n'),
        (1189, 1191, '        raise BackupError(f"cannot create a restore directory ({type(exc).__name__})") from None\n    descriptor, name = tempfile.mkstemp(prefix=prefix, dir=target.parent)\n    temporary = Path(name)\n'),
        (1208, 1210, ''),
        (1219, 1221, '    except sqlite3.Error as exc:\n        raise BackupError(f"database restore failed ({type(exc).__name__})") from None\n    except OSError as exc:\n        raise BackupError(f"database restore failed ({type(exc).__name__})") from None\n'),
        (1227, 1228, '    replace_file(item.temporary, item.target)\n'),
        (1231, 1250, 'def _stage_restore(source: Path, manifest: dict, config: AppConfig,\n                   skip_roles: set[str]) -> tuple[list[_StagedFile], list[Path]]:\n    items: list[_StagedFile] = []\n    created: list[Path] = []\n    try:\n        for row in manifest["databases"]:\n            if not row["exists"] or row.get("role") in skip_roles:\n                continue\n            target = Path(row["path"]).resolve()\n            if not target.exists():\n                created.append(target)\n            items.append(_StagedFile(\n                "database", target,\n                _stage_file(source / row["backup"], target, row["sha256"], prefix=".backup-db-"),\n                row.get("role"),\n            ))\n        config_target = Path(config.config_path)\n        if not config_target.exists():\n            created.append(config_target)\n        items.append(_StagedFile(\n            "config", config_target,\n            _stage_file(source / manifest["config"]["name"], config_target,\n                        manifest["config"]["sha256"], prefix=".backup-config-"),\n            "config",\n        ))\n        for row in manifest["secrets"]:\n            target = Path(row["path"]).resolve()\n            if not target.exists():\n                created.append(target)\n            items.append(_StagedFile(\n                "secret", target,\n                _stage_file(source / row["file"], target, row["sha256"], prefix=".backup-secret-"),\n                row["reference"],\n            ))\n        return items, created\n    except BaseException:\n        for item in items:\n            item.temporary.unlink(missing_ok=True)\n        raise\n'),
        (1252, 1254, 'def _rollback(config: AppConfig, safety: Backup, *, skip_roles: set[str],\n              created: list[Path]) -> None:\n    """Best-effort return to the pre-restore safety backup."""\n    manifest = _load_manifest(safety.path)\n    items, _ = _stage_restore(safety.path, manifest, config, skip_roles)\n    safety_targets = {item.target for item in items}\n'),
        (1255, 1281, '        for item in items:\n            _replace_staged(item)\n        for target in created:\n            if target in safety_targets:\n                continue\n            target.unlink(missing_ok=True)\n            for suffix in ("-wal", "-shm", "-journal"):\n                Path(str(target) + suffix).unlink(missing_ok=True)\n            _sync_directory(target.parent)\n        for target in {item.target.parent for item in items}:\n            _sync_directory(target)\n    finally:\n        for item in items:\n            item.temporary.unlink(missing_ok=True)\n'),
        (1283, 1286, 'def restore(config: AppConfig, backup_id: str) -> dict:\n    """Verify, validate, snapshot, stage and atomically apply one backup."""\n    try:\n        return _restore(config, backup_id)\n    except BackupError:\n        raise\n    except (CVEBeaconError, OSError, sqlite3.Error, shutil.Error) as exc:\n        raise _failure("backup restore", exc) from None\n'),
        (1288, 1335, 'def _restore(config: AppConfig, backup_id: str) -> dict:\n    # Refuse contention before verification, validation or any filesystem work.\n    with _locked(config, "backup-restore"):\n        return _restore_locked(config, backup_id)\n'),
        (1337, 1340, 'def _restore_locked(config: AppConfig, backup_id: str) -> dict:\n    backup, manifest = _verify(config, backup_id)\n    _refuse_newer(manifest)\n    restored, validation_directory, validation_copies = _validate_restored_config(\n        config, backup.path, manifest\n    )\n'),
        (1341, 1347, '        _validate_restore(config, restored, manifest, validation_copies)\n        own_job = dashboard_job_id()\n        active = [job for job in _active_jobs(config) if job["id"] != own_job]\n        if active:\n            labels = ", ".join(\n                f"job {job[\'id\']} ({job[\'operation\']}, {job[\'status\']})" for job in active\n'),
        (1348, 1349, '            raise BackupError(\n                "restore refused while dashboard jobs are active: " + labels\n                + "; wait for them to finish or cancel them from the Operations page"\n            )\n        skip_roles = {"users", "jobs"} if own_job is not None else set()\n        preserved = _preserved_absent(manifest)\n        safety = _create(\n            config,\n            include_secrets=bool(manifest["secrets"]),\n            created_by="pre-restore",\n            extra_databases=[Path(row["path"]) for row in manifest["databases"] if row["exists"]],\n            extra_secret_paths=[Path(row["path"]) for row in manifest["secrets"]],\n        )\n        items: list[_StagedFile] = []\n        created: list[Path] = []\n        try:\n            items, created = _stage_restore(backup.path, manifest, config, skip_roles)\n            try:\n                for item in items:\n                    _replace_staged(item)\n                from .update_state import migrate\n\n                migrate(load_config(config.config_path))\n            except KeyboardInterrupt:\n                _rollback(config, safety, skip_roles=skip_roles, created=created)\n                raise\n            except BaseException as exc:\n                try:\n                    _rollback(config, safety, skip_roles=skip_roles, created=created)\n                except BaseException as rollback_exc:\n                    raise BackupError(\n                        f"restore failed ({type(exc).__name__}) and automatic rollback "\n                        f"from safety backup {safety.id} is incomplete "\n                        f"({type(rollback_exc).__name__}); restore it manually"\n                    ) from None\n'),
        (1350, 1381, '                    f"restore failed ({type(exc).__name__}); previous state restored "\n                    f"from safety backup {safety.id}"\n                ) from None\n        finally:\n            for item in items:\n                item.temporary.unlink(missing_ok=True)\n        skipped = sorted({\n            row["role"] for row in manifest["databases"]\n            if row.get("role") in skip_roles and row["exists"]\n        })\n        return {\n            "restored": backup_id,\n            "safety": safety.id,\n            "databases": sum(1 for item in items if item.kind == "database"),\n            "secrets": [item.reference for item in items if item.kind == "secret"],\n            **({"skipped": skipped} if skipped else {}),\n            **({"preserved": preserved} if preserved else {}),\n        }\n'),
        (1382, 1442, '        if validation_directory is not None:\n            validation_directory.cleanup()\n'),
        (1455, 1460, ''),
        (1461, 1463, ''),
        (1466, 1468, '    if not root.is_dir():\n        return {"removed": [], "kept": 0}\n    policy = config.backup\n    cutoff = datetime.now(timezone.utc) - timedelta(days=policy.retention_days)\n'),
        (1469, 1478, '    valid = [backup for backup in backups if backup.valid]\n    keep = {backup.id for backup in valid[:policy.keep_min]}\n    removed = []\n    for backup in backups:\n        if backup.id in keep:\n'),
        (1479, 1481, '        try:\n            created = datetime.fromisoformat(backup.created_at or "")\n            if created.tzinfo is None:\n                created = created.replace(tzinfo=timezone.utc)\n        except (TypeError, ValueError):\n'),
        (1482, 1547, '        if created >= cutoff:\n'),
        (1548, 1548, '        shutil.rmtree(backup.path)\n'),
        (1551, 1557, '    return {"removed": removed, "kept": len(backups) - len(removed)}\n'),
        (1582, 1590, ''),
        (1597, 1599, '                archive.add(backup.path / row["name"], arcname=f"{backup.id}/{row[\'name\']}")\n'),
        (1604, 1609, ''),
        (1617, 1661, 'def summary(config: AppConfig) -> dict:\n    backups = list_backups(config)\n    valid = [backup for backup in backups if backup.valid]\n'),
        (1682, 1684, ''),
        (1694, 1699, ''),
        (1701, 1702, '                  f"{schema}  {state}")\n'),
        (1707, 1708, ''),
        (1709, 1718, '                        created_by=created_by)\n        print(f"created {backup.id}: {backup.databases} database(s), {backup.size_label}")\n        return 0\n'),
        (1720, 1727, '        print(f"verified {backup.id}: {backup.databases} database(s), {backup.size_label}")\n'),
        (1729, 1730, ''),
        (1731, 1732, ''),
        (1733, 1734, '                answer = input(f"Restore backup {args.backup_id}? [y/N] ").strip().casefold()\n'),
        (1739, 1748, '        result = restore(config, args.backup_id)\n        print(f"restored {result[\'restored\']}; safety backup {result[\'safety\']}")\n        if result.get("skipped"):\n            print("preserved live dashboard job history: " + ", ".join(result["skipped"]))\n        if result.get("preserved"):\n            print("left live data in place for entries absent from the backup: "\n                  + ", ".join(result["preserved"]))\n        return 0\n'),
        (1750, 1752, ''),
        (1755, 1794, ''),
    ]),
    ('config.py', '312f04a4da1d47fb0844f1f86434103a96717aab0ff9f271c6016d26ceea3e82', [
        (92, 100, ''),
        (152, 153, ''),
        (628, 631, ''),
    ]),
    ('errors.py', '5025d48f43efb576d58cff23648e2371f10fc46750dee10bd750fa8f0915f57a', [
    ]),
    ('http.py', 'b2422cea96f1b57b56a3ce1a6428aea8e6315cd189322d4af2fb886db8f51be9', [
    ]),
    ('identity.py', '17e02629b60a99960ae554e22b08e5fea9eb026ccefcddaf328bf59ee5cd84e0', [
        (85, 87, ''),
        (97, 103, '    if any(\n'),
        (115, 116, '        if not isinstance(value, str) or any(ord(char) < 32 for char in value):\n'),
    ]),
    ('inventory.py', 'e92aca27355f3e7cc62863a57094ee78702a1560de8dc441290c50a1097671ce', [
        (67, 70, '    text = unicodedata.normalize("NFKC", _cell_text(value)).strip()\n'),
        (107, 110, ''),
        (115, 115, '        mapped = {name: columns.get(name, name) for name in CANONICAL_FIELDS + OPTIONAL_FIELDS}\n'),
        (121, 122, '        for canonical in CANONICAL_FIELDS + OPTIONAL_FIELDS:\n'),
        (133, 134, '                value = _normalized(raw) if canonical in {"asset_id", "category", "system_id", "client"} or (not advanced and canonical in {"vendor", "product"}) else (raw or "").strip()\n'),
        (135, 136, '                if "\\x00" in values[canonical]:\n'),
    ]),
    ('launching.py', '9adce033115647e7cc5ed821788b4eb86e8bb719fa17afc261b9cb3938d39467', [
    ]),
    ('locking.py', 'ff0676754c318f16b13b09932cb260a16b78b55be8bbf821a8ebda9e88574967', [
        (92, 93, '    if operation in {"scan", "web-detect", "web-plan", "web-assets", "client-inventory"} or (operation == "run" and config.effective_inventory is not None):\n'),
        (114, 116, ''),
        (242, 244, '    def __init__(self, path: str | Path, *, command: str | None = None):\n'),
        (245, 246, ''),
        (252, 254, '        labels = {"scan", "run", "web-detect", "web-detect --plan", "web-assets", "client-inventory"}\n'),
        (516, 517, '                private_directory(self.path.parent)\n'),
        (524, 526, '            return private_file(self.path, create=create, readonly=not create and os.name != "nt", owner_only=False)\n'),
    ]),
    ('models.py', 'a3da18d71ce7e4597c38a453f9772f919c157e3ccd96ac4910f124fb7f76ef6b', [
        (26, 31, ''),
        (64, 67, ''),
        (128, 129, '        value = asdict(self)\n'),
        (136, 139, '            if value["vulnerability"].get(key) is None:\n                value["vulnerability"].pop(key, None)\n        value["vulnerability"]["advisory_id"] = self.vulnerability.primary_id\n        value["applicability"] = self.applicability.value\n'),
        (140, 151, '            value["vulnerability"]["epss_date"] = self.vulnerability.epss_date.isoformat()\n        for item in value["evidence"]:\n            item["retrieved_at"] = item["retrieved_at"].isoformat()\n        return value\n'),
        (172, 173, '            "asset": asdict(self.asset),\n'),
        (176, 177, '                    **asdict(health),\n'),
    ]),
    ('optional_sources.py', '8ae1b8d293a0b0216db2aa0ad1ac5f1c816f4d56901f0f7a49480c366e4f0afc', [
        (362, 366, '    """Return a deep copy without disabled-source metadata or evidence."""\n    value = copy.deepcopy(payload)\n    vulnerability = value.get("vulnerability")\n'),
        (367, 368, ''),
        (369, 370, '            for key in VULNCHECK_FIELDS:\n                vulnerability.pop(key, None)\n'),
        (371, 380, '            for key in CVEDB_FIELDS:\n                vulnerability.pop(key, None)\n    if not vulncheck or not cvedb:\n'),
        (385, 400, '        evidence = value.get("evidence")\n        if isinstance(evidence, (list, tuple)):\n            value["evidence"] = [\n                item\n                for item in evidence\n                if not (isinstance(item, dict) and item.get("source") in hidden)\n            ]\n'),
    ]),
    ('passwords.py', '08911f9ee4a7bdefb45d97df2e379e277e2e7827420b631030711bd331be7c32', [
    ]),
    ('private_storage.py', '901f24ef8f5fc405f49b715e451be3129e9f4d93b623efcbc7d7185165fcea0f', [
        (12, 13, 'def private_directory(path: Path, *, owner_only: bool = False) -> None:\n'),
        (15, 16, '        windows_directory(path, owner_only=owner_only)\n'),
        (17, 23, '    existing = path.absolute()\n    while not existing.exists() and not existing.is_symlink():\n        existing = existing.parent\n    _check_directory_chain(existing)\n    ensure_private_directory(path)\n'),
    ]),
    ('publication.py', 'b49b39c008e3f5013d6e3cecb7de2cab6720dcacfbdcf0b2f65015cd188a165e', [
    ]),
    ('release_repository.py', '6922dacd70bdfdf5e75ed83ae165565220d106617575e01b0c819a1621e5a7d4', [
    ]),
    ('snapshot.py', '6294ee4b36302e96bd837aea4ad70cc6c275957618242049ac806bc6ddf160fd', [
    ]),
    ('sources/__init__.py', 'dbc4f6ec779136af838819f736bb30b7a2ed71ea748fd54e3aea25bfc5042ddc', [
    ]),
    ('sources/common.py', 'd1ec613cb713e37207cd3e19688ac8c384f67db0b8606c54ac006e1b064f353e', [
    ]),
    ('sources/cve_list.py', 'b7d47abc4062ee743e81b4315a29ef03190968c34fd862e99c25957e06deade5', [
    ]),
    ('sources/epss.py', '784d40ebd8d122305f36bb9982cad5f073a5cb4e58a388c94d4220a706f128da', [
    ]),
    ('sources/euvd.py', '01c15f337a9da2ca6b668760fb46ce375d249aa68d50222b7b4d06e6d51a4dff', [
    ]),
    ('sources/kev.py', 'beff963a13b6a9a657d9d5145634dbc5ea5a8f6cd33f38b444d0862f5b5d8d08', [
    ]),
    ('sources/nvd.py', '351844196c25b8bff3af79b57546b046d357dd35407960204ea4284e2ad9b7da', [
        (52, 54, ''),
    ]),
    ('sources/shodan_cvedb.py', '8f55425f2e777fc27e69faf9f6ba3bc75e5f860086d9310cc9f249a4bfb3bb68', [
    ]),
    ('sources/vulncheck.py', 'aee3bb20a4c6a69001280956b9e9d94d634ecf3481e7d813383bdc66f1b12ab4', [
    ]),
    ('state.py', '0f97664db9d8a15985346f7e0fba967207b245fcffb3ce96b5d40e16e05c837b', [
        (8, 10, 'from contextlib import closing, contextmanager\nfrom dataclasses import asdict, replace\n'),
        (11, 12, ''),
        (13, 14, 'from typing import Iterator, Sequence\n'),
        (15, 17, ''),
        (30, 34, ''),
        (65, 84, ''),
        (124, 152, ''),
        (166, 186, ''),
        (204, 209, '        with self.transaction() as db:\n'),
        (368, 413, ''),
        (422, 424, '                    db.execute("INSERT INTO scan_assets VALUES (?,?,?)", (\n                        run_id, result.asset.asset_id, json.dumps({"asset": asdict(result.asset),\n'),
        (427, 436, '                    db.execute(\n                        "INSERT INTO scan_asset_clients(run_id,asset_id,client,client_key) VALUES (?,?,?,?)",\n                        (\n                            run_id,\n                            result.asset.asset_id,\n                            result.asset.client,\n                            result.asset.client.casefold(),\n                        ),\n'),
        (437, 437, '                    for health in result.source_health:\n                        db.execute(\n                            "INSERT INTO source_health VALUES (?,?,?,?,?,?,?)",\n                            (run_id, result.asset.asset_id, health.source, health.status.value, health.checked_at.isoformat(), health.message, health.freshness_at.isoformat() if health.freshness_at else None),\n                        )\n'),
        (443, 444, ''),
        (445, 451, '                        linked = {row[0] for row in db.execute(\n                            f"SELECT primary_id FROM advisory_aliases WHERE asset_id=? AND alias IN ({marks})",\n                            (finding.asset.asset_id, *identifiers))}\n'),
        (466, 466, '                        seeds = ",".join("(?)" for _ in candidates)\n                        known = db.execute(\n                            "WITH RECURSIVE names(identifier) AS ("\n                            f" VALUES {seeds}"\n                            " UNION SELECT aa.alias FROM advisory_aliases aa JOIN names n"\n                            " ON aa.primary_id=n.identifier WHERE aa.asset_id=?"\n                            " UNION SELECT aa.primary_id FROM advisory_aliases aa JOIN names n"\n                            " ON aa.alias=n.identifier WHERE aa.asset_id=?"\n                            ") SELECT identifier FROM names",\n                            (*candidates, finding.asset.asset_id, finding.asset.asset_id),\n                        )\n'),
        (467, 482, '                        snapshot_identifiers.update(row[0] for row in known)\n'),
        (486, 493, '                            db.execute(\n                                "INSERT INTO scan_findings(run_id,asset_id,identifier,advisory_id,applicability)"\n                                " VALUES (?,?,?,?,?) ON CONFLICT(run_id,asset_id,identifier)"\n                                " DO UPDATE SET advisory_id=excluded.advisory_id,"\n                                " applicability=excluded.applicability"\n                                " WHERE CASE excluded.applicability WHEN \'affected\' THEN 2"\n                                " WHEN \'needs_review\' THEN 1 ELSE 0 END >"\n                                " CASE scan_findings.applicability WHEN \'affected\' THEN 2"\n                                " WHEN \'needs_review\' THEN 1 ELSE 0 END",\n                                (\n                                    run_id,\n                                    finding.asset.asset_id,\n                                    value,\n                                    primary_id,\n                                    finding.applicability.value,\n                                ),\n                            )\n                        payload = json.dumps(finding.to_dict(), sort_keys=True, ensure_ascii=False)\n                        fingerprint = material_fingerprint(finding)\n'),
        (503, 504, '                            current = json.loads(payload)\n'),
        (541, 544, '                            payload = json.dumps(finding.to_dict(), sort_keys=True, ensure_ascii=False)\n                            fingerprint = material_fingerprint(finding)\n'),
        (556, 558, ''),
        (559, 566, '                            db.execute("UPDATE advisory_aliases SET primary_id=? WHERE asset_id=? AND primary_id=?",\n                                       (primary, finding.asset.asset_id, alias))\n'),
        (575, 578, '                        db.execute(\n                            """INSERT INTO scan_finding_details(run_id,asset_id,advisory_id,first_seen,last_seen,payload_json)\n                               VALUES (?,?,?,?,?,?)\n                               ON CONFLICT(run_id,asset_id,advisory_id) DO UPDATE SET\n                                 last_seen=excluded.last_seen, payload_json=excluded.payload_json""",\n                            (run_id, finding.asset.asset_id, primary, first_seen, completed, payload),\n                        )\n'),
        (590, 593, ''),
        (628, 629, ''),
        (630, 634, ''),
        (635, 636, ''),
        (637, 644, '        """Read one consistent view without changing findings, events or delivery state."""\n        self.initialize()\n        with closing(self._connect()) as db:\n            db.execute("BEGIN")\n'),
        (647, 651, '            events_sql = "SELECT event_id,occurred_at,asset_id,cve_id,event_type FROM events"\n            events_values: tuple[str, ...] = ()\n'),
        (652, 665, '                # Filter on each event\'s own payload before the recent-events\n                # cap is charged, so hidden CVEDB-only events cannot displace\n                # core changes.\n                events_sql += (\n                    " WHERE NOT (COALESCE(json_extract(payload_json, \'$.reason\'), \'\') = ?"\n                    " AND COALESCE(json_extract(payload_json, \'$.applicability\'), \'\') = ?)"\n                )\n                events_values = (CVEDB_ONLY_REASON, Applicability.NEEDS_REVIEW.value)\n            events_sql += " ORDER BY event_id DESC LIMIT 20"\n'),
        (667, 700, ''),
        (704, 726, '                "findings": [{"finding": json.loads(row["payload_json"]), "first_seen": row["first_seen"], "last_seen": row["last_seen"]}\n                             for row in db.execute("SELECT * FROM current_findings f WHERE NOT EXISTS (SELECT 1 FROM advisory_aliases a WHERE a.asset_id=f.asset_id AND a.alias=f.cve_id AND a.primary_id!=f.cve_id) ORDER BY asset_id,cve_id")],\n                "assets": [json.loads(row[0]) for row in db.execute("SELECT payload_json FROM scan_assets WHERE run_id=?", (run_id,))],\n                "health": [dict(row) for row in db.execute("SELECT asset_id,source,status,checked_at,message,freshness_at FROM source_health WHERE run_id=? ORDER BY asset_id,source", (run_id,))],\n                "events": [dict(row) for row in db.execute(events_sql, events_values)],\n                "deliveries": [dict(row) for row in db.execute("SELECT d.event_id,d.channel,d.state,d.attempts,d.updated_at,e.asset_id,e.cve_id FROM deliveries d JOIN events e ON e.event_id=d.event_id ORDER BY d.updated_at DESC LIMIT 20")],\n                "delivery_counts": [dict(row) for row in db.execute("SELECT channel,state,COUNT(*) AS count FROM deliveries GROUP BY channel,state")],\n'),
        (761, 761, '            db.rollback()\n'),
        (762, 767, ''),
        (796, 796, '        self.initialize()\n'),
        (814, 815, '        with closing(self._connect()) as db:\n'),
        (857, 858, '        self.initialize()\n        with closing(self._connect()) as db:\n'),
    ]),
    ('watch/__init__.py', 'dd8bde877477fb5a3f3834714d1c51d0803865ecda74a3f08c1126180e4c242c', [
    ]),
    ('watch/catalog.py', 'f1bb4bfa21fad6b8172343a60ac91ac5b4fef4af121affe6048dd64defe7cbeb', [
    ]),
    ('watch/chain.py', '6cea8e277cdb93f0b3e7d75eb539644a351c6608f8b379125740a513ca2c2d0c', [
    ]),
    ('watch/channels.py', 'f4ff6e002e9760b6bbe8bf191eb539cae71c0ffc74c322153a508987ef753c8b', [
    ]),
    ('watch/directories.py', '11966305a6cde467684a53352436ceea3ee5d8c166f2cdd60679b1a03c538046', [
    ]),
    ('watch/explorer_index.py', '98871ebdb27f2ff3419b0f0c2f5964c15f8bd893b3f43ce0740f424c0be9d2bc', [
    ]),
    ('watch/identity.py', '8701ba3578889129a85658fb32e0c6ff23419d05fd48505a42990102baf5b797', [
    ]),
    ('watch/permissions.py', '3f43941abe5ebb6cf3468ffccdcd05cc2fcc15c10886115c068d83d9ae2c4172', [
    ]),
    ('watch/records.py', '4e82d2c0653b78a1b3fac8eb0eed5c3716ddd7c17347a81b018aa54ce2c1e432', [
        (19, 22, ''),
        (23, 24, '    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)\n'),
    ]),
    ('watch/reported.py', '92945fff3533afa386fc644f5219daf8abf8af4e1ba1d442db0464ab5acbcb2a', [
    ]),
    ('watch/rules.py', '0c8ce11f5b5ed32846ab2950963764410595753a0934dc7dfee6b85d083f3f1f', [
    ]),
    ('watch/store.py', '1ba95dff260dbc02300c8cc21ea7157871bbce423f4daf8f5d971d06b69f2552', [
        (11, 12, 'from contextlib import closing, contextmanager\n'),
        (14, 15, ''),
        (72, 73, ''),
        (136, 153, ''),
        (1101, 1101, '    def _write_nvd(\n        self,\n        db: sqlite3.Connection,\n        record: WatchRecord,\n        now: str,\n    ) -> str:\n        row = self._row(db, record.cve_id)\n        content = _nvd_content(record)\n        if row is None:\n            columns = (\n                "cve_id",\n                *_NVD_CONTENT_COLUMNS,\n                "first_seen",\n                "updated_at",\n            )\n            values = (record.cve_id, *content.values(), now, now)\n            marks = ",".join("?" for _ in columns)\n            db.execute(\n                f"INSERT INTO watch_cve({\',\'.join(columns)}) VALUES ({marks})", values\n            )\n            return "new"\n        if all(row[column] == content[column] for column in _NVD_CONTENT_COLUMNS):\n            return "unchanged"\n        columns = (*_NVD_CONTENT_COLUMNS, "updated_at")\n        assignments = ", ".join(f"{column}=?" for column in columns)\n        values = (\n            *(content[column] for column in _NVD_CONTENT_COLUMNS),\n            now,\n            record.cve_id,\n        )\n        db.execute(f"UPDATE watch_cve SET {assignments} WHERE cve_id=?", values)\n        return "changed"\n\n'),
        (1152, 1161, ''),
        (1167, 1169, '            cisa_kev=self._kev_row(db, "cisa", identifier),\n            eu_kev=self._kev_row(db, "eu", identifier),\n'),
        (1171, 1173, '            epss=self._epss_row(db, identifier) if "epss" in catalogs else None,\n            first_seen=row["first_seen"],\n'),
        (1299, 1301, '                    self._write_nvd(db, WatchRecord(record.cve_id, "published"), now)\n'),
        (1325, 1329, '        primary = self._record(row)\n'),
        (1347, 1465, ''),
        (1468, 1470, '        written, new_ids, changed_ids, unchanged = [], [], [], 0\n'),
        (1471, 1488, '            for record in records:\n                origin = db.execute("DELETE FROM watch_origin WHERE cve_id=?", (record.cve_id,)).rowcount\n                outcome = self._write_nvd(db, record, now)\n                db.execute("DELETE FROM watch_lookup WHERE cve_id=?", (record.cve_id,))\n                db.execute("DELETE FROM watch_source_check WHERE cve_id=? AND source=\'nvd\'", (record.cve_id,))\n                if outcome == "unchanged" and not origin:\n                    unchanged += 1\n                    continue\n                written.append(record.cve_id)\n                (new_ids if outcome == "new" else changed_ids).append(record.cve_id)\n            views = self._refresh_views(db, written, catalogs, now)\n            queued = self._mark_touched(db, written, now)\n'),
        (1490, 1491, '        return StepCounts(new=views.new, changed=views.changed, unchanged=unchanged,\n                          new_ids=tuple(new_ids), changed_ids=tuple(changed_ids), touched_ids=queued)\n'),
        (2256, 2257, '        self, event_ids: Iterable[int], *, per_event: int = 20\n'),
        (2272, 2273, '        with self.read() as db:\n'),
        (2804, 2805, '        self, identifiers: Iterable[str]\n'),
        (2807, 2808, '        with self.read() as db:\n'),
    ]),
    ('watch/users.py', 'c2821f98b86996753a5e1646359702074d108caa140553786975d69b68124fef', [
        (91, 100, ''),
        (242, 282, ''),
        (713, 714, ''),
        (817, 831, ''),
        (928, 1044, '    def users(self) -> tuple[User, ...]:\n        self.initialize()\n        with closing(self._connect()) as db:\n'),
        (1700, 1702, '        account = account or os_account()\n        host = host or host_name()\n        cursor = db.execute(\n            "INSERT INTO cb_user_audit("\n            "action,username,actor,at,os_account,host,chain) "\n            "VALUES (?,?,?,?,?,?,\'\')",\n            (action, username, actor, at, account, host),\n'),
        (1703, 1703, '        row_id = int(cursor.lastrowid)\n        previous = db.execute(\n            "SELECT chain FROM cb_user_audit WHERE id<? ORDER BY id DESC LIMIT 1",\n            (row_id,),\n        ).fetchone()\n        values = {\n            "id": row_id,\n            "action": action,\n            "username": username,\n            "at": at,\n            "os_account": account,\n            "host": host,\n        }\n        if actor is not None:\n            values["actor"] = actor\n        db.execute(\n            "UPDATE cb_user_audit SET chain=? WHERE id=?",\n            (chain_hash(previous["chain"] if previous else "", values), row_id),\n        )\n        return row_id\n'),
    ]),
    ('web_assets.py', '30ddb8beea2b46c4355100258fe68b4a0bbdf80171413eaf99f6ef03c61db80d', [
        (7, 8, ''),
        (27, 28, ''),
        (193, 194, ''),
        (197, 198, '        web_inventory_sync.detection_started(config, document["client"], run_id)\n'),
        (216, 227, '        web_inventory_sync.detection_finished(config, document["client"], run_id)\n'),
    ]),
    ('web_inventory.py', '5b24192059228682e38c1bf1f9ac663e83e2d6ba378a9a3567d8dd9c5591e430', [
    ]),
    ('windows_private.py', 'f3cab7b46397b71761dc210e29b748d188c7cb702b473c5de143c0e9ff0214d0', [
        (110, 123, ''),
        (152, 153, 'def private_directory(path: Path, *, owner_only=False):\n'),
        (167, 168, '    if not path.exists():\n'),
        (172, 173, '            if not _mkdir(str(path), c.byref(attributes)) and c.get_last_error() != 183:\n'),
    ]),
    ('xlsx_safety.py', 'cfb2785e1df7b84c7052c11f103b5a2c90a822afd7c7badf4d64e616c2bd85bc', [
    ]),
]
