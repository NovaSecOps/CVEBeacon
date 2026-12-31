"""Inventory inspection, loading, normalization, and validation."""

from __future__ import annotations

import csv
import json
import re
import unicodedata
from zipfile import BadZipFile
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from datetime import date, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

import yaml
from openpyxl import load_workbook
from openpyxl.utils.exceptions import InvalidFileException

from .applicability import known_version
from .config import CANONICAL_FIELDS, CREDENTIAL_TEXT, MAPPING_CREDENTIAL, OPTIONAL_FIELDS, InventoryConfig
from .identity import normalize_asset
from .errors import InventoryValidationError, ValidationIssue
from .models import Asset
from .xlsx_safety import MAX_ARCHIVE_BYTES, check_workbook

SUPPORTED_FORMATS = {"xlsx", "csv", "json", "yaml"}
PREVIEW_COLUMN_LIMIT = 256
MAX_CONTRACT_ROWS = 100_000
MAX_CONTRACT_TEXT = 8192
FORMULA = object()
FILE_HINT = (
    "Check the file name and read permissions. A relative [inventory] path starts beside the "
    "configuration file. A relative path on the command line starts in the current folder."
)
CSV_ENCODING_ERROR = (
    'Cannot decode the CSV file. Save it as CSV UTF-8 and remove any encoding setting under '
    '[inventory]. For Windows-1252 files, you can instead set encoding = "cp1252" there.'
)


def version_note(assets, numbers=None):
    examples = []
    count = literal = 0
    for asset in assets:
        version = asset.version
        if asset.commit:
            continue
        if known_version(version):
            if not re.fullmatch(r"[vV]?(?:\d+\.)+[xX](?:\.[xX])*", version):
                continue
            literal += 1
        count += 1
        if count <= 3:
            label = f"row {numbers[asset.asset_id.casefold()]}" if numbers else asset.asset_id[:80]
            examples.append(f"{label} ({version[:80] or 'blank'})")
    if count:
        subject = "1 row with a version" if count == 1 else f"{count} rows with versions"
        note = f"{subject} to check, including {', '.join(examples)}."
        if literal:
            note += " Labels like 4.x are literal text. Enter the installed version if you know it."
        if count > literal:
            note += " Matches for blank or unknown versions may need review."
        return note + " The values stay unchanged."


def _missing_columns(names: list[str]) -> InventoryValidationError:
    visible = [
        "[redacted]" if CREDENTIAL_TEXT.search(name) or MAPPING_CREDENTIAL.search(name) else name
        for name in names
    ]
    return InventoryValidationError([ValidationIssue(
        "mapped columns not found: " + ", ".join(visible)
        + ". Run cvebeacon inventory inspect for the configured .csv or .xlsx file. "
        "For another file or extension, check its headings directly. Match them in [inventory.columns] or rename them."
    )])


def detect_format(path: Path, configured: str = "auto") -> str:
    if configured != "auto":
        value = configured.casefold().lstrip(".")
        if value == "yml":
            value = "yaml"
        if value not in SUPPORTED_FORMATS:
            raise InventoryValidationError(
                [ValidationIssue(f"unsupported inventory format: {configured}")]
            )
        return value
    suffix = path.suffix.casefold().lstrip(".")
    if suffix == "yml":
        suffix = "yaml"
    if suffix not in SUPPORTED_FORMATS:
        raise InventoryValidationError(
            [ValidationIssue(f"cannot detect inventory format from extension: {path.suffix}")]
        )
    return suffix


def _cell_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    return str(value)


def _normalized(value: Any) -> str:
    text = unicodedata.normalize(
        "NFKC", value if isinstance(value, str) else _cell_text(value)
    ).strip()
    if "\x00" in text:
        raise ValueError("contains a null character")
    return text


def has_control_characters(text: str) -> bool:
    return any(unicodedata.category(char) in {"Cc", "Cs"} for char in text)


def normalize_version(value: Any) -> str:
    """Strip a version and reject control-only text.

    Surrounding whitespace is normalized before the version is kept, so a
    legacy value padded with tabs or newlines still loads. A version may also
    be blank because it is optional, so check the raw text when stripping
    leaves nothing: a control-only value must stay rejected.
    """
    if value is not None and not isinstance(value, str):
        raise ValueError("must be text; numeric, date, boolean and compound values cannot preserve inventory spelling")
    text = (value or "").strip()
    if has_control_characters(text or value or ""):
        raise ValueError("contains a control character")
    return text


def _resolve_records(root: Any, path: str | None) -> Any:
    current = root
    if path:
        if not isinstance(path, str):
            raise InventoryValidationError([ValidationIssue("inventory.records_path must be text")])
        for component in path.split("."):
            if not component:
                raise KeyError("records path contains an empty component")
            if not isinstance(current, Mapping) or component not in current:
                raise KeyError(f"records path component not found: {component}")
            current = current[component]
    return current


def _validate_rows(rows: Iterable[tuple[str, Mapping[str, Any]]], columns: Mapping[str, str]) -> list[Asset]:
    issues: list[ValidationIssue] = []
    assets: list[Asset] = []
    seen_ids: dict[str, str] = {}
    fields = CANONICAL_FIELDS + OPTIONAL_FIELDS
    mapped = {name: columns.get(name, name) for name in fields}
    normalized_always = {"asset_id", "category", "system_id", "client"}
    for location, row in rows:
        if not isinstance(row, Mapping):
            issues.append(ValidationIssue("record must be an object", location))
            continue
        values: dict[str, str] = {}
        advanced = any(row.get(mapped[name]) for name in ("purl", "cpe", "ecosystem", "commit"))
        required = ("asset_id",) if advanced else ("asset_id", "vendor", "product")
        if any(mapped[name] not in row for name in required):
            issues.append(ValidationIssue("record is missing mapped fields", location))
            continue
        row_has_value = False
        for canonical in fields:
            source_name = mapped[canonical]
            raw = row.get(source_name)
            if raw not in (None, ""):
                row_has_value = True
            try:
                if raw is not None and not isinstance(raw, str):
                    raise ValueError("must be text; numeric, date, boolean and compound values cannot preserve inventory spelling")
                # Exact package identifiers must not undergo compatibility
                # Unicode normalization (which can change registry identity).
                # Versions keep the 0.2.x acceptance rule so existing inventory
                # rows load with the same text and identity.
                value = _normalized(raw) if canonical in normalized_always or (not advanced and canonical in {"vendor", "product"}) else (raw or "").strip()
                values[canonical] = value
                if "\x00" in value:
                    raise ValueError("contains a null character")
            except (TypeError, ValueError) as exc:
                issues.append(
                    ValidationIssue(f"{canonical} cannot be normalized: {exc}", location)
                )
                values[canonical] = ""
        if not row_has_value:
            continue
        try:
            asset = normalize_asset(Asset(**values))
        except ValueError as exc:
            issues.append(ValidationIssue(str(exc), location))
            continue
        duplicate_key = values["asset_id"].casefold()
        if duplicate_key in seen_ids:
            issues.append(
                ValidationIssue(
                    f"duplicate asset_id; first seen at {seen_ids[duplicate_key]}", location
                )
            )
            continue
        seen_ids[duplicate_key] = location
        assets.append(asset)
    if issues:
        raise InventoryValidationError(issues)
    if not assets:
        raise InventoryValidationError([ValidationIssue("inventory contains no valid records")])
    return assets


@contextmanager
def _open_workbook(path, *, data_only=False, upload=False, header_row=1):
    try:
        with path.open("rb") as source:
            raw = source.read(MAX_ARCHIVE_BYTES + 1)
        with BytesIO(raw) as stream:
            limits = ({"row_limit": MAX_CONTRACT_ROWS + header_row, "column_limit": PREVIEW_COLUMN_LIMIT}
                      if upload else {})
            check_workbook(stream, use_dimensions=not upload, **limits)
            workbook = load_workbook(stream, read_only=True, data_only=data_only, keep_links=False)
            try:
                yield workbook
            finally:
                workbook.close()
    except (FileNotFoundError, PermissionError) as exc:
        raise InventoryValidationError([ValidationIssue(f"The workbook could not be read. {FILE_HINT}")]) from exc
    except (OSError, ValueError, BadZipFile, InvalidFileException, KeyError, IndexError, SyntaxError, RuntimeError) as exc:
        raise InventoryValidationError([ValidationIssue("The workbook could not be read.")]) from exc


def _xlsx_rows(config: InventoryConfig, *, unmapped: bool = False) -> Iterable[tuple[str, Mapping[str, Any]]]:
    with _open_workbook(config.path, upload=unmapped, header_row=config.header_row) as workbook:
        if config.worksheet:
            if config.worksheet not in workbook.sheetnames:
                raise InventoryValidationError(
                    [ValidationIssue(f"worksheet not found: {config.worksheet}")]
                )
            worksheet = workbook[config.worksheet]
        else:
            worksheet = workbook[workbook.sheetnames[0]]
        if unmapped:
            if ((worksheet.max_column or 0) > PREVIEW_COLUMN_LIMIT
                    or (worksheet.max_row or 0) > MAX_CONTRACT_ROWS + config.header_row):
                raise InventoryValidationError([ValidationIssue("the worksheet is too large")])
            # Derive rows from actual cells, rather than trusting the advertised
            # used range to include all of the inventory.
            worksheet.reset_dimensions()
        header_cells = next(
            worksheet.iter_rows(
                min_row=config.header_row, max_row=config.header_row, values_only=True
            ),
            None,
        )
        if header_cells is None:
            raise InventoryValidationError(
                [ValidationIssue(f"header row {config.header_row} does not exist")]
            )
        headers = [_normalized(value) for value in header_cells]
        if unmapped and len(headers) > PREVIEW_COLUMN_LIMIT:
            raise InventoryValidationError([ValidationIssue("the worksheet has too many columns")])
        if any(not value for value in headers):
            raise InventoryValidationError(
                [ValidationIssue("header row contains a blank column name")]
            )
        if len({value.casefold() for value in headers}) != len(headers):
            raise InventoryValidationError(
                [ValidationIssue("header row contains duplicate column names")]
            )
        header_lookup = {name.casefold(): name for name in headers}
        mapped = {name: config.columns.get(name, name) for name in CANONICAL_FIELDS + OPTIONAL_FIELDS}
        advanced = any(mapped[name].casefold() in header_lookup for name in ("purl", "cpe", "ecosystem", "commit"))
        required = ("asset_id",) if advanced else ("asset_id", "vendor", "product")
        missing = [mapped[name] for name in required if mapped[name].casefold() not in header_lookup]
        if missing and not unmapped:
            raise _missing_columns(missing)
        for row_number, values in enumerate(
            worksheet.iter_rows(min_row=config.header_row + 1),
            start=config.header_row + 1,
        ):
            if unmapped:
                if len(values) > len(headers) and any(cell.value is not None for cell in values[len(headers):]):
                    raise InventoryValidationError([ValidationIssue("a cell is missing a column name", f"row {row_number}")])
                yield f"row {row_number}", {
                    name: FORMULA if cell.data_type == "f" else cell.value
                    for name, cell in zip(headers, values)
                }
                continue
            raw_cells = dict(zip(headers, values))
            if any(raw_cells[header_lookup[name.casefold()]].data_type == "f" for name in mapped.values() if name.casefold() in header_lookup):
                raise InventoryValidationError([ValidationIssue("mapped inventory cells must contain text, not formulas", f"row {row_number}")])
            raw = {name: cell.value for name, cell in raw_cells.items()}
            yield f"sheet {worksheet.title!r}, row {row_number}", {
                configured: raw.get(header_lookup[configured.casefold()])
                for configured in mapped.values() if configured.casefold() in header_lookup
            }


def _upload_csv_lines(handle):
    while line := handle.readline(2 * 1024 * 1024 + 1):
        if len(line) > 2 * 1024 * 1024:
            raise InventoryValidationError([ValidationIssue("a CSV line is too long")])
        yield line


def _csv_rows(config: InventoryConfig, *, unmapped: bool = False) -> Iterable[tuple[str, Mapping[str, Any]]]:
    try:
        handle = config.path.open("r", encoding=config.encoding, newline="")
    except (FileNotFoundError, PermissionError) as exc:
        raise InventoryValidationError([ValidationIssue(f"cannot read CSV: {exc}. {FILE_HINT}")]) from exc
    except (OSError, LookupError, ValueError) as exc:
        raise InventoryValidationError([ValidationIssue(f"cannot read CSV: {exc}")]) from exc
    with handle:
        try:
            reader = csv.reader(_upload_csv_lines(handle) if unmapped else handle, delimiter=config.delimiter, strict=True)
            fieldnames = next(reader, None)
            if not fieldnames:
                raise InventoryValidationError([ValidationIssue("CSV has no header row")])
            headers = [_normalized(value) for value in fieldnames]
            if unmapped and any(not name for name in headers):
                raise InventoryValidationError([ValidationIssue("CSV header contains a blank column name")])
            if unmapped and len(headers) > PREVIEW_COLUMN_LIMIT:
                raise InventoryValidationError([ValidationIssue("CSV header contains too many columns")])
            if len({value.casefold() for value in headers}) != len(headers):
                raise InventoryValidationError(
                    [ValidationIssue("CSV header contains duplicate column names")]
                )
            header_lookup = {name.casefold(): name for name in headers}
            mapped = {name: config.columns.get(name, name) for name in CANONICAL_FIELDS + OPTIONAL_FIELDS}
            advanced = any(mapped[name].casefold() in header_lookup for name in ("purl", "cpe", "ecosystem", "commit"))
            required = ("asset_id",) if advanced else ("asset_id", "vendor", "product")
            missing = [mapped[name] for name in required if mapped[name].casefold() not in header_lookup]
            if missing and not unmapped:
                raise _missing_columns(missing)
            while True:
                row_number = reader.line_num + 1
                values = next(reader, None)
                if values is None:
                    break
                if not values:
                    continue
                if len(values) > len(headers):
                    raise InventoryValidationError([ValidationIssue("CSV row has more fields than its header", f"row {row_number}")])
                row = dict(zip(headers, values))
                if unmapped:
                    yield f"row {row_number}", row
                    continue
                yield f"row {row_number}", {
                    configured: row.get(header_lookup[configured.casefold()])
                    for configured in mapped.values() if configured.casefold() in header_lookup
                }
        except UnicodeError as exc:
            location = None
            # The decoder reads ahead. Only count lines if its buffer starts at byte zero.
            if (isinstance(exc, UnicodeDecodeError) and exc.encoding == "utf-8"
                    and handle.seekable() and handle.buffer.tell() == len(exc.object)):
                prefix = exc.object[:exc.start].replace(b"\r\n", b"\n")
                line = 1 + prefix.count(b"\n") + prefix.count(b"\r")
                location = f"line {line}"
            raise InventoryValidationError([ValidationIssue(CSV_ENCODING_ERROR, location)]) from None
        except ValueError:
            raise InventoryValidationError([ValidationIssue("cannot read CSV inventory")]) from None
        except csv.Error:
            raise InventoryValidationError(
                [ValidationIssue(f"malformed CSV near line {reader.line_num}")]
            ) from None


class BoundedYAMLLoader(yaml.SafeLoader):
    """Limit YAML parsing before the constructor allocates a large object tree."""

    depth = 0
    nodes = 0

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise InventoryValidationError([ValidationIssue("YAML aliases are not supported. Use a separate value for each field.")])
        if self.depth >= 32 or self.nodes >= 1_000_000:
            raise InventoryValidationError([ValidationIssue("The YAML is too complex. Split it into smaller files.")])
        self.depth += 1
        self.nodes += 1
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_mapping(self, node, deep=False):
        # Alias-based merges are refused during composition. Reject merges
        # written with inline mappings before SafeLoader flattens them, too.
        if any(key.tag == "tag:yaml.org,2002:merge" for key, _ in node.value):
            raise InventoryValidationError([ValidationIssue("YAML merge keys are not supported. Use a separate value for each field.")])
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise InventoryValidationError([ValidationIssue("The YAML contains duplicate field names.")])
        return mapping


def decode_inventory_yaml(text):
    return yaml.load(text, Loader=BoundedYAMLLoader)


def _structured_error(kind: str, error: BaseException) -> str:
    """Return a parser diagnostic without source text or parser excerpts."""
    if isinstance(error, RecursionError):
        return f"cannot read {kind.upper()} inventory: nesting is too deep"
    if isinstance(error, json.JSONDecodeError):
        return f"cannot read JSON inventory near line {error.lineno}"
    if isinstance(error, yaml.YAMLError):
        mark = getattr(error, "problem_mark", None)
        if mark is not None:
            return f"cannot read YAML inventory near line {mark.line + 1}"
        return "cannot read YAML inventory"
    return f"cannot read {kind.upper()} inventory"


PARTIAL_SNAPSHOT = "Some sources or records were skipped. Collect a complete inventory before sharing reports."


def configured_manifest_path(inventory: InventoryConfig | None) -> Path | None:
    path = inventory.path if inventory else None
    if path is None:
        return None
    kind = path.suffix if inventory.format == "auto" else inventory.format
    if kind.casefold().lstrip(".") in {"json", "yaml", "yml"}:
        return path.with_name(path.name + ".manifest.json")
    return None


def _snapshot_generation(config: InventoryConfig):
    """Detect a publication or rollback between reading the two files."""
    stamps = []
    for path in (config.path, configured_manifest_path(config)):
        try:
            info = path.lstat()
        except FileNotFoundError:
            stamps.append(None)
        except OSError as exc:
            raise InventoryValidationError([ValidationIssue("Cannot check the inventory and manifest.")]) from exc
        else:
            stamps.append((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
    return stamps


def _structured_rows(config: InventoryConfig, kind: str, *, unmapped: bool = False,
                     warnings: list[str] | None = None) -> Iterable[tuple[str, Mapping[str, Any]]]:
    try:
        # Keep the original bytes for the manifest check, including any CRLF or BOM.
        generation = _snapshot_generation(config) if warnings is not None else None
        data = config.path.read_bytes() if generation is not None else None
        text = data.decode(config.encoding) if data is not None else config.path.read_text(encoding=config.encoding)
        if unmapped:
            from .inventory_preview import decode_upload_records
            root = decode_upload_records(text, kind)
        else:
            root = json.loads(text) if kind == "json" else decode_inventory_yaml(text)
        records = _resolve_records(root, config.records_path)
    except (OSError, LookupError, ValueError, RecursionError, yaml.YAMLError) as exc:
        raise InventoryValidationError([ValidationIssue(_structured_error(kind, exc))]) from exc
    if not isinstance(records, list):
        location = config.records_path or "document root"
        raise InventoryValidationError(
            [ValidationIssue("configured records value must be a list", location)]
        )
    if data is not None:
        from .web_inventory import configured_snapshot_partial

        partial = configured_snapshot_partial(config.path, data, len(records))
        if generation != _snapshot_generation(config):
            raise InventoryValidationError([ValidationIssue("The inventory or manifest changed while reading. Try again.")])
        if partial:
            warnings.append(PARTIAL_SNAPSHOT)
        del data
    for index, record in enumerate(records):
        yield (f"row {index + 1}" if unmapped else f"record {index}"), record


def validate_records(records: Iterable[Mapping[str, Any]]) -> list[Asset]:
    """Validate canonical inventory records with the same rules as file input.

    This public boundary performs no IO, discovery, applicability or state writes.
    """
    return _validate_rows(((f"record {index}", row) for index, row in enumerate(records)), {})


class EmptyInventoryError(InventoryValidationError):
    """No assets remain after merging the enabled inventories."""


def load_inventory(config: InventoryConfig, *, snapshot_directory: Path | None = None,
                   managed_warnings: list[str] | None = None, managed_candidate=None,
                   require_all=False) -> list[Asset]:
    if require_all and managed_warnings is None:
        managed_warnings = []
    assets = _validate_rows(inventory_rows(config, warnings=managed_warnings), config.columns) if config.path else []
    if config.web_snapshots:
        if snapshot_directory is None:
            raise InventoryValidationError([ValidationIssue("web snapshots require the data directory")])
        from .web_inventory import append_snapshots
        assets = append_snapshots(assets, snapshot_directory, require_all=require_all, warnings=managed_warnings)
    if config.managed_directory is not None:
        from .managed_inventory import append_managed_inventory
        assets = append_managed_inventory(
            assets, config.managed_directory, configured=config.path, users_path=config.managed_users_path,
            warnings=managed_warnings, candidate=managed_candidate,
        )
    if require_all and managed_warnings:
        raise InventoryValidationError([ValidationIssue("Some inventories could not be checked.")])
    if not assets:
        raise EmptyInventoryError([ValidationIssue("inventory contains no valid records")])
    return assets


def inventory_rows(config: InventoryConfig, *, unmapped: bool = False, warnings: list[str] | None = None):
    kind = detect_format(config.path, config.format)
    if kind == "xlsx":
        return _xlsx_rows(config, unmapped=unmapped)
    if kind == "csv":
        return _csv_rows(config, unmapped=unmapped)
    return _structured_rows(config, kind, unmapped=unmapped, warnings=warnings)


def inspect_inventory(path: str | Path, *, header_row: int = 1, encoding: str = "utf-8-sig", delimiter: str = ",") -> dict[str, Any]:
    source = Path(path).expanduser().resolve()
    kind = detect_format(source)
    if kind == "xlsx":
        with _open_workbook(source, data_only=True) as workbook:
            sheets: list[dict[str, Any]] = []
            for worksheet in workbook.worksheets:
                headers = next(
                    worksheet.iter_rows(
                        min_row=header_row, max_row=header_row, values_only=True
                    ),
                    (),
                )
                sheets.append(
                    {
                        "name": worksheet.title,
                        "headers": [_cell_text(value).strip() for value in headers],
                        "max_row": worksheet.max_row,
                        "max_column": worksheet.max_column,
                    }
                )
            return {"path": str(source), "format": kind, "sheets": sheets}
    if kind == "csv":
        try:
            with source.open("r", encoding=encoding, newline="") as handle:
                reader = csv.reader(handle, delimiter=delimiter)
                headers = next(reader, [])
                sample = [row for _, row in zip(range(3), reader)]
        except UnicodeError:
            raise InventoryValidationError([ValidationIssue(
                CSV_ENCODING_ERROR + " Run cvebeacon inventory inspect without a file name to use the configuration."
            )]) from None
        except (OSError, LookupError, ValueError, csv.Error):
            raise InventoryValidationError([ValidationIssue("cannot read CSV inventory")]) from None
        return {"path": str(source), "format": kind, "headers": headers, "sample_rows": sample}
    try:
        text = source.read_text(encoding=encoding)
        root = json.loads(text) if kind == "json" else decode_inventory_yaml(text)
    except (OSError, LookupError, ValueError, RecursionError, yaml.YAMLError) as exc:
        raise InventoryValidationError([ValidationIssue(_structured_error(kind, exc))]) from exc
    result: dict[str, Any] = {"path": str(source), "format": kind, "root_type": type(root).__name__}
    if isinstance(root, list):
        result["record_count"] = len(root)
        if root and isinstance(root[0], Mapping):
            result["first_record_fields"] = list(root[0].keys())
    elif isinstance(root, Mapping):
        result["top_level_keys"] = list(root.keys())
        result["list_keys"] = [key for key, value in root.items() if isinstance(value, list)]
    return result
