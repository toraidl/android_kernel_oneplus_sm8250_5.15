#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only inventory and validation for SM8250 boot/vendor module trees."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import re
import stat
import sys
from pathlib import Path, PurePosixPath
from typing import Any

SCHEMA = "sm8250.module-manifest"
VERSION = 1
TARGETS = {"findx3", "kebab"}
PARTITIONS = {"boot", "vendor"}
MODULE_ROOT = "lib/modules/5.15"
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
FEATURE_EXCLUDES: dict[tuple[str, str], tuple[str, ...]] = {
    ("boot", "hybridswap"): ("zram.ko",),
    ("vendor", "hybridswap"): ("zram.ko",),
}
MUTUALLY_EXCLUSIVE_GROUPS: dict[str, tuple[tuple[str, ...], ...]] = {
    "boot": (("zram.ko", "oplus_bsp_hybridswap_zram.ko"),),
    "vendor": (("zram.ko", "oplus_bsp_hybridswap_zram.ko"),),
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _issue(code: str, severity: str = "error", **details: Any) -> dict[str, Any]:
    return {"code": code, "severity": severity, **details}


def _safe_path(value: str) -> bool:
    path = PurePosixPath(value)
    return bool(value) and not path.is_absolute() and all(
        part not in ("", ".", "..") for part in path.parts
    )


def _module_path(value: str) -> bool:
    return _safe_path(value) and value.endswith(".ko")


def parse_modules_load(data: bytes) -> dict[str, Any]:
    """Parse modules.load while preserving the order of non-comment entries."""
    issues: list[dict[str, Any]] = []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return {"items": [], "issues": [_issue("modules_load_not_utf8")]}
    items: list[str] = []
    for number, raw in enumerate(text.splitlines(), 1):
        item = raw.partition("#")[0].strip()
        if not item:
            continue
        if not _module_path(item):
            issues.append(_issue("invalid_modules_load_path", line=number, value=item))
            continue
        if item in items:
            issues.append(_issue("duplicate_load_entry", line=number, module=item))
        items.append(item)
    return {"items": items, "issues": issues}


def parse_modules_dep(data: bytes) -> dict[str, Any]:
    """Parse modules.dep as ordered module/dependency rows."""
    issues: list[dict[str, Any]] = []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return {"entries": [], "issues": [_issue("modules_dep_not_utf8")]}
    entries: list[dict[str, Any]] = []
    keys: set[str] = set()
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.partition("#")[0].strip()
        if not line:
            continue
        if ":" not in line:
            issues.append(_issue("malformed_dep_line", line=number, value=raw))
            continue
        module, remainder = line.split(":", 1)
        module = module.strip()
        depends = remainder.split()
        if not _module_path(module) or any(not _module_path(dep) for dep in depends):
            issues.append(_issue("invalid_dep_path", line=number, module=module))
            continue
        if module in keys:
            issues.append(_issue("duplicate_dep_entry", line=number, module=module))
        keys.add(module)
        if len(depends) != len(set(depends)):
            issues.append(_issue("duplicate_dependency", line=number, module=module))
        entries.append({"module": module, "depends": depends, "index": len(entries)})
    return {"entries": entries, "issues": issues}


def _classify(path: str) -> str:
    if path == "fx3_override" or path.startswith("fx3_override/"):
        return "override"
    if path.endswith(".ko"):
        return "module"
    if PurePosixPath(path).name.startswith("modules."):
        return "metadata"
    return "other"


def _scan(root: str | Path) -> tuple[dict[str, dict[str, Any]], dict[str, bytes], list[dict[str, Any]]]:
    base = Path(root)
    if not base.is_dir():
        raise ValueError("module root must be an existing directory")
    files: dict[str, dict[str, Any]] = {}
    contents: dict[str, bytes] = {}
    issues: list[dict[str, Any]] = []
    for path in sorted(base.rglob("*")):
        if path.is_dir() and not path.is_symlink():
            continue
        rel = path.relative_to(base).as_posix()
        if not _safe_path(rel):
            issues.append(_issue("unsafe_tree_path", path=rel))
            continue
        if path.is_symlink():
            issues.append(_issue("symlink_not_supported", path=rel))
            continue
        if not path.is_file():
            issues.append(_issue("non_regular_file", path=rel))
            continue
        digest = sha256_file(path)
        mode = format(stat.S_IMODE(path.stat().st_mode), "04o")
        if rel in {"modules.load", "modules.dep"}:
            contents[rel] = path.read_bytes()
        files[rel] = {
            "path": rel,
            "sha256": digest,
            "mode": mode,
            "kind": _classify(rel),
        }
    return files, contents, issues


def _source(source_id: str | None, image_sha256: str | None) -> dict[str, Any]:
    if image_sha256 is not None:
        image_sha256 = image_sha256.lower()
    return {"id": source_id, "image_sha256": image_sha256}


def build_manifest(
    root: str | Path,
    target: str,
    partition: str,
    *,
    source_id: str | None = None,
    image_sha256: str | None = None,
) -> dict[str, Any]:
    """Inventory one extracted lib/modules/5.15 root; never copies or changes files."""
    if not isinstance(target, str) or target not in TARGETS:
        raise ValueError(f"target must be one of {sorted(TARGETS)}")
    if not isinstance(partition, str) or partition not in PARTITIONS:
        raise ValueError(f"partition must be one of {sorted(PARTITIONS)}")
    if source_id is not None and (not isinstance(source_id, str) or not source_id.strip()):
        raise ValueError("source_id must be a non-empty string")
    if image_sha256 is not None and (
        not isinstance(image_sha256, str) or not HASH_RE.fullmatch(image_sha256.lower())
    ):
        raise ValueError("image_sha256 must be 64 lowercase hexadecimal characters")

    files, contents, findings = _scan(root)
    for row in files.values():
        if row["kind"] == "other":
            findings.append(_issue("unclassified_file", path=row["path"]))
    file_index = {entry["path"]: entry for entry in files.values()}
    module_paths = sorted(path for path, row in files.items() if row["kind"] == "module")
    duplicate_names = sorted(
        name for name, count in Counter(PurePosixPath(path).name for path in module_paths).items()
        if count > 1
    )
    if duplicate_names:
        findings.append(_issue("duplicate_module_basename", modules=duplicate_names))
    override_paths = sorted(path for path, row in files.items() if row["kind"] == "override")
    load_path, dep_path = "modules.load", "modules.dep"
    if load_path not in contents:
        findings.append(_issue("modules_load_missing"))
    if dep_path not in contents:
        findings.append(_issue("modules_dep_missing"))
    load = parse_modules_load(contents.get(load_path, b""))
    dep = parse_modules_dep(contents.get(dep_path, b""))
    findings.extend(load["issues"])
    findings.extend(dep["issues"])

    module_set = set(module_paths)
    load_indexes: dict[str, int] = {}
    for index, module in enumerate(load["items"]):
        if module not in module_set:
            findings.append(_issue("load_entry_missing_file", module=module, index=index))
        else:
            load_indexes[module] = index
    dep_keys: dict[str, list[str]] = {}
    referenced: set[str] = set()
    dep_entries = dep["entries"]
    for row in dep_entries:
        dep_keys[row["module"]] = row["depends"]
        referenced.update(row["depends"])
        if row["module"] not in module_set:
            findings.append(_issue("dep_entry_missing_file", module=row["module"]))
        for dependency in row["depends"]:
            if dependency not in module_set:
                findings.append(_issue(
                    "dependency_missing_file", module=row["module"], dependency=dependency
                ))

    loaded = set(load_indexes)
    if not module_paths:
        findings.append(_issue("empty_module_tree"))
    if not load["items"]:
        findings.append(_issue("empty_modules_load"))
    for module in load["items"]:
        if module in module_set and module not in dep_keys:
            findings.append(_issue("loaded_module_without_dep_entry", module=module))
    for provider in referenced:
        if provider in module_set and provider not in dep_keys:
            findings.append(_issue("dependency_provider_without_dep_entry", module=provider))
    for module in module_paths:
        if module not in dep_keys:
            severity = "warning" if module not in loaded and module not in referenced else "error"
            findings.append(_issue("module_without_dep_entry", severity, module=module))
    for module, dependencies in dep_keys.items():
        for dependency in dependencies:
            if (module in load_indexes and dependency in load_indexes
                    and load_indexes[dependency] > load_indexes[module]):
                findings.append(_issue(
                    "load_order_dependency_inversion",
                    module=module,
                    dependency=dependency,
                    module_index=load_indexes[module],
                    dependency_index=load_indexes[dependency],
                ))

    graph = {module: [dep for dep in dependencies if dep in module_set]
             for module, dependencies in dep_keys.items() if module in module_set}
    visiting: set[str] = set()
    visited: set[str] = set()
    cycles: list[list[str]] = []

    def visit(module: str, trail: list[str]) -> None:
        if module in visiting:
            start = trail.index(module) if module in trail else 0
            cycle = trail[start:] + [module]
            if cycle not in cycles:
                cycles.append(cycle)
            return
        if module in visited:
            return
        visiting.add(module)
        for dependency in graph.get(module, []):
            visit(dependency, trail + [module])
        visiting.remove(module)
        visited.add(module)

    for module in sorted(graph):
        visit(module, [])
    for cycle in cycles:
        findings.append(_issue("dependency_cycle", modules=cycle))

    modules = []
    for path in module_paths:
        if path in loaded:
            state = "early"
        elif path in dep_keys or path in referenced:
            state = "on_demand"
        else:
            state = "present_only"
        row = file_index[path]
        modules.append({
            "path": path,
            "sha256": row["sha256"],
            "mode": row["mode"],
            "present": True,
            "load_state": state,
            "load_index": load_indexes.get(path),
            "dep_entry": path in dep_keys,
            "dependency_provider": path in referenced,
        })
    modules.sort(key=lambda row: (
        0 if row["load_index"] is not None else 1,
        row["load_index"] if row["load_index"] is not None else row["path"],
    ))

    fx3_override = [file_index[path] for path in override_paths]
    if fx3_override:
        findings.append(_issue("fx3_override_residue", "info", count=len(fx3_override)))
    for row in modules:
        if row["load_state"] == "present_only":
            findings.append(_issue("present_only_module", "info", module=row["path"]))

    if not source_id:
        findings.append(_issue("source_identity_unknown", "error"))
    if image_sha256 is None:
        findings.append(_issue("source_image_identity_unknown", "error"))
    severity = {row["severity"] for row in findings}
    if "error" in severity:
        unknown_source = {"source_identity_unknown", "source_image_identity_unknown"}
        status = "INDETERMINATE" if any(row["code"] in unknown_source for row in findings) else "INVALID"
    elif "warning" in severity or "info" in severity:
        status = "REVIEW_REQUIRED"
    else:
        status = "VERIFIED"

    return {
        "schema": SCHEMA,
        "version": VERSION,
        "target": target,
        "partition": partition,
        "module_root": MODULE_ROOT,
        "source": _source(source_id, image_sha256),
        "files": list(files.values()),
        "modules": modules,
        "fx3_override": fx3_override,
        "load_order": {
            "path": load_path,
            "sha256": sha256(contents[load_path]) if load_path in contents else None,
            "content": contents[load_path].decode("utf-8", "replace") if load_path in contents else None,
            "items": load["items"],
        },
        "dependencies": {
            "path": dep_path,
            "sha256": sha256(contents[dep_path]) if dep_path in contents else None,
            "content": contents[dep_path].decode("utf-8", "replace") if dep_path in contents else None,
            "entries": dep_entries,
        },
        "findings": findings,
        "status": status,
        "counts": {
            "files": len(files),
            "modules": len(modules),
            "overrides": len(fx3_override),
            "load_order": len(load["items"]),
            "dependency_rows": len(dep_entries),
            "metadata_files": sum(row["kind"] == "metadata" for row in files.values()),
        },
    }


def validate_manifest(
    root: str | Path,
    manifest: dict[str, Any],
    *,
    expected_target: str | None = None,
    expected_partition: str | None = None,
    expected_image_sha256: str | None = None,
) -> dict[str, Any]:
    """Compare an extracted tree against an explicit lock; unknown locks never pass."""
    if not isinstance(manifest, dict):
        return {"ok": False, "status": "INDETERMINATE", "target": None, "partition": None,
                "issues": [_issue("manifest_not_object")], "baseline_findings": [], "compared_files": 0}
    issues: list[dict[str, Any]] = []
    required = {
        "schema", "version", "target", "partition", "module_root", "source",
        "files", "modules", "fx3_override", "load_order", "dependencies",
        "findings", "status", "counts",
    }
    if set(manifest) != required:
        issues.append(_issue("manifest_fields_incomplete_or_unknown",
                             missing=sorted(required - set(manifest)),
                             unknown=sorted(set(manifest) - required)))
    target, partition = manifest.get("target"), manifest.get("partition")
    if (not isinstance(target, str) or target not in TARGETS
            or not isinstance(partition, str) or partition not in PARTITIONS):
        issues.append(_issue("manifest_target_or_partition_unknown", target=target, partition=partition))
    if expected_target and target != expected_target:
        issues.append(_issue("target_mismatch", expected=expected_target, actual=target))
    if expected_partition and partition != expected_partition:
        issues.append(_issue("partition_mismatch", expected=expected_partition, actual=partition))
    source = manifest.get("source") or {}
    if not isinstance(source, dict):
        issues.append(_issue("manifest_source_malformed"))
        source = {}
    if expected_image_sha256 is not None:
        if not isinstance(expected_image_sha256, str) or not HASH_RE.fullmatch(expected_image_sha256.lower()):
            issues.append(_issue("invalid_expected_image_hash"))
        elif source.get("image_sha256") != expected_image_sha256.lower():
            issues.append(_issue("source_image_hash_mismatch"))
    if (not source.get("id") or not isinstance(source.get("image_sha256"), str)
            or not HASH_RE.fullmatch(source.get("image_sha256", ""))):
        issues.append(_issue("source_identity_unknown"))
    try:
        canonical = build_manifest(
            root, target, partition,
            source_id=source.get("id"),
            image_sha256=source.get("image_sha256"),
        )
    except (OSError, ValueError, TypeError) as exc:
        canonical = {}
        issues.append(_issue("cannot_rebuild_canonical_manifest", message=str(exc)))

    compare_keys = (
        "schema", "version", "target", "partition", "module_root", "source",
        "files", "modules", "fx3_override", "load_order", "dependencies",
        "findings", "status", "counts",
    )
    for key in compare_keys:
        if key in manifest and key in canonical and manifest[key] != canonical[key]:
            issues.append(_issue("manifest_field_mismatch", field=key))
    baseline_findings = canonical.get("findings", manifest.get("findings", []))
    baseline_errors = [row for row in baseline_findings if row.get("severity") == "error"]
    identity_ok = bool(source.get("id") and source.get("image_sha256"))
    ok = not issues and identity_ok and not baseline_errors
    if not identity_ok:
        status = "INDETERMINATE"
    elif issues:
        status = "MISMATCH"
    elif baseline_errors:
        status = "INVALID_BASELINE"
    elif baseline_findings:
        status = "VERIFIED_WITH_BASELINE_FINDINGS"
    else:
        status = "VERIFIED"
    return {
        "ok": ok,
        "status": status,
        "target": target,
        "partition": partition,
        "issues": issues,
        "baseline_findings": baseline_findings,
        "compared_files": len(canonical.get("files", [])),
    }


def _read_lines(path: Path, label: str | None = None) -> tuple[list[str], list[dict[str, Any]]]:
    result: list[str] = []
    issues: list[dict[str, Any]] = []
    if not path.is_file():
        return result, [_issue("board_list_missing", path=label or path.name)]
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        item = raw.partition("#")[0].strip()
        if not item:
            continue
        if not _module_path(item) or "/" in item:
            issues.append(_issue("invalid_board_module", path=label or path.name, line=number, value=item))
            continue
        result.append(item)
    return result, issues


def _board_features(
    path: Path, overrides: dict[str, str], label: str | None = None
) -> tuple[list[tuple[str, bool]], list[dict[str, Any]]]:
    features: list[tuple[str, bool]] = []
    issues: list[dict[str, Any]] = []
    if not path.is_file():
        return features, [_issue("board_config_missing", path=label or path.name)]
    pattern = re.compile(r"^\s*(OPLUS_FEATURE_[A-Z0-9_]+)\s*(?:\?=|:=|=)\s*([^\s#]+)")
    seen: set[str] = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        match = pattern.match(line)
        if not match:
            continue
        key, value = match.groups()
        if key in seen:
            continue
        seen.add(key)
        value = overrides.get(key, value).lower()
        if value in {"yes", "y", "1", "true"}:
            features.append((key, True))
        elif value in {"no", "n", "0", "false"}:
            features.append((key, False))
        else:
            issues.append(_issue("unknown_feature_value", line=number, feature=key, value=value))
    unknown = sorted(set(overrides) - seen)
    for key in unknown:
        issues.append(_issue("unknown_feature_override", feature=key))
    return features, issues


def resolve_board_modules(
    repository: str | Path,
    target: str,
    partition: str,
    *,
    feature_overrides: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Expand common, enabled feature, and target lists in stable order."""
    if target not in TARGETS or partition not in PARTITIONS:
        raise ValueError("target and partition must be explicit supported values")
    base = Path(repository)
    overrides = feature_overrides or {}
    sources: list[str] = []
    features: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    common = base / "boards" / "common" / f"modules.{partition}.common"
    common_label = common.relative_to(base).as_posix()
    common_items, errs = _read_lines(common, common_label)
    sources.append(common_label)
    issues.extend(errs)
    items = list(common_items)

    board_path = base / "boards" / target / "board.mk"
    enabled, errs = _board_features(board_path, overrides, board_path.relative_to(base).as_posix())
    issues.extend(errs)
    for key, on in enabled:
        feature = key.removeprefix("OPLUS_FEATURE_").lower()
        list_path = base / "boards" / "features" / feature / f"modules.{partition}"
        feature_row: dict[str, Any] = {"name": feature, "variable": key, "enabled": on}
        if on:
            excluded = FEATURE_EXCLUDES.get((partition, feature), ())
            if excluded:
                excluded_set = set(excluded)
                removed = [item for item in items if item in excluded_set]
                if removed:
                    items = [item for item in items if item not in excluded_set]
                    feature_row["excluded"] = removed
            if list_path.is_file():
                list_label = list_path.relative_to(base).as_posix()
                values, errs = _read_lines(list_path, list_label)
                sources.append(list_label)
                issues.extend(errs)
                feature_row["modules"] = values
                items.extend(values)
        features.append(feature_row)

    target_list = base / "boards" / target / f"modules.{partition}.extra"
    if target_list.exists():
        list_label = target_list.relative_to(base).as_posix()
        values, errs = _read_lines(target_list, list_label)
        sources.append(list_label)
        issues.extend(errs)
        items.extend(values)
    duplicates = sorted(name for name, count in Counter(items).items() if count > 1)
    if duplicates:
        issues.append(_issue("duplicate_board_module", modules=duplicates))
    item_set = set(items)
    for group in MUTUALLY_EXCLUSIVE_GROUPS.get(partition, ()):
        present = [name for name in group if name in item_set]
        if len(present) > 1:
            issues.append(_issue("mutually_exclusive_board_modules", modules=present))
    return {"target": target, "partition": partition, "sources": sources,
            "features": features, "modules": items, "duplicates": duplicates, "issues": issues}


def compare_board_modules(resolution: dict[str, Any], manifest: dict[str, Any] | None) -> dict[str, Any]:
    issues = list(resolution.get("issues", []))
    if manifest is None:
        issues.append(_issue("baseline_manifest_required"))
        return {"status": "INDETERMINATE", "ok": False, "issues": issues,
                "board_modules": resolution.get("modules", []), "missing_from_board": [],
                "listed_not_in_archive": [], "dependency_closure_missing": []}
    required = {
        "schema", "version", "target", "partition", "module_root", "source",
        "files", "modules", "fx3_override", "load_order", "dependencies",
        "findings", "status", "counts",
    }
    if set(manifest) != required or manifest.get("schema") != SCHEMA or manifest.get("version") != VERSION:
        issues.append(_issue("malformed_manifest"))
    if (manifest.get("target") != resolution.get("target")
            or manifest.get("partition") != resolution.get("partition")):
        issues.append(_issue("target_partition_mismatch"))
    source = manifest.get("source") or {}
    if not isinstance(source, dict):
        issues.append(_issue("manifest_source_malformed"))
        source = {}
    if (not source.get("id") or not isinstance(source.get("image_sha256"), str)
            or not HASH_RE.fullmatch(source.get("image_sha256", ""))):
        issues.append(_issue("source_identity_unknown"))
    findings = manifest.get("findings")
    module_rows = manifest.get("modules")
    if not isinstance(findings, list) or not isinstance(module_rows, list):
        issues.append(_issue("manifest_module_data_malformed"))
        findings, module_rows = [], []
    if any(not isinstance(row, dict) or not isinstance(row.get("path"), str)
           or not _module_path(row.get("path", "")) or not isinstance(row.get("sha256"), str)
           or not HASH_RE.fullmatch(row.get("sha256", "")) or row.get("present") is not True
           for row in module_rows):
        issues.append(_issue("manifest_module_row_malformed"))
        module_rows = []
    if any(isinstance(row, dict) and row.get("severity") == "error" for row in findings):
        issues.append(_issue("archive_manifest_has_errors"))
    archive = {PurePosixPath(row["path"]).name for row in module_rows}
    selected = set(resolution.get("modules", []))
    missing = sorted(archive - selected)
    absent = sorted(selected - archive)
    if missing:
        issues.append(_issue("archive_modules_missing_from_board", count=len(missing), modules=missing))
    if absent:
        issues.append(_issue("board_modules_not_in_archive", count=len(absent), modules=absent))
    dependency_data = manifest.get("dependencies")
    if not isinstance(dependency_data, dict) or not isinstance(dependency_data.get("entries"), list):
        issues.append(_issue("manifest_dependencies_malformed"))
        dependency_data = {"entries": []}
    if any(not isinstance(row, dict) or not isinstance(row.get("module"), str)
           or not _module_path(row.get("module", "")) or not isinstance(row.get("depends"), list)
           or any(not isinstance(dep, str) or not _module_path(dep) for dep in row.get("depends", []))
           for row in dependency_data["entries"]):
        issues.append(_issue("manifest_dependency_row_malformed"))
        dependency_data = {"entries": []}
    dep_map = {row["module"]: row["depends"] for row in dependency_data["entries"]
               if isinstance(row, dict) and isinstance(row.get("module"), str)
               and isinstance(row.get("depends"), list)}
    closure_missing = sorted(
        {dep for module in selected for dep in dep_map.get(module, []) if dep not in selected}
    )
    if closure_missing:
        issues.append(_issue("board_dependency_closure_missing", modules=closure_missing))
    ok = not issues
    return {"status": "VERIFIED" if ok else "INCOMPLETE", "ok": ok, "issues": issues,
            "board_modules": resolution.get("modules", []), "missing_from_board": missing,
            "listed_not_in_archive": absent, "dependency_closure_missing": closure_missing}


def _json(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="build a JSON lock from an extracted module root")
    inspect.add_argument("--root", required=True, type=Path)
    inspect.add_argument("--target", required=True, choices=sorted(TARGETS))
    inspect.add_argument("--partition", required=True, choices=sorted(PARTITIONS))
    inspect.add_argument("--source-id")
    inspect.add_argument("--source-image", type=Path, help="hash this image; its path is never recorded")
    inspect.add_argument("--output", type=Path, help="write the lock here; default is stdout")

    validate = commands.add_parser("validate", help="compare a tree against an explicit JSON lock")
    validate.add_argument("--root", required=True, type=Path)
    validate.add_argument("--manifest", required=True, type=Path)
    validate.add_argument("--target", choices=sorted(TARGETS))
    validate.add_argument("--partition", choices=sorted(PARTITIONS))
    validate.add_argument("--source-image", type=Path, help="verify the lock against this image SHA-256")

    board = commands.add_parser("board", help="resolve board lists and compare them with an explicit lock")
    board.add_argument("--repo", required=True, type=Path)
    board.add_argument("--target", required=True, choices=sorted(TARGETS))
    board.add_argument("--partition", required=True, choices=sorted(PARTITIONS))
    board.add_argument("--manifest", type=Path)
    board.add_argument("--feature", action="append", default=[], metavar="NAME=VALUE")
    args = parser.parse_args(argv)

    try:
        if args.command == "inspect":
            digest = sha256_file(args.source_image) if args.source_image else None
            result = build_manifest(args.root, args.target, args.partition,
                                    source_id=args.source_id, image_sha256=digest)
            output = _json(result)
            if args.output:
                if _inside(args.output, args.root):
                    raise ValueError("manifest output must be outside the module root")
                args.output.parent.mkdir(parents=True, exist_ok=True)
                with args.output.open("x", encoding="utf-8") as stream:
                    stream.write(output)
            else:
                sys.stdout.write(output)
            return 0
        if args.command == "validate":
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                raise ValueError("manifest JSON must be an object")
            image_digest = sha256_file(args.source_image) if args.source_image else None
            result = validate_manifest(args.root, manifest, expected_target=args.target,
                                       expected_partition=args.partition,
                                       expected_image_sha256=image_digest)
            sys.stdout.write(_json(result))
            return 0 if result["ok"] else 2
        feature_overrides: dict[str, str] = {}
        for pair in args.feature:
            if "=" not in pair:
                raise ValueError("--feature must use NAME=VALUE")
            key, value = pair.split("=", 1)
            if not key.startswith("OPLUS_FEATURE_"):
                key = "OPLUS_FEATURE_" + key.upper()
            feature_overrides[key] = value
        resolution = resolve_board_modules(args.repo, args.target, args.partition,
                                           feature_overrides=feature_overrides)
        manifest = json.loads(args.manifest.read_text(encoding="utf-8")) if args.manifest else None
        if manifest is not None and not isinstance(manifest, dict):
            raise ValueError("manifest JSON must be an object")
        result = {"resolution": resolution,
                  "comparison": compare_board_modules(resolution, manifest)}
        sys.stdout.write(_json(result))
        return 0 if result["comparison"]["ok"] else 2
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"module_manifest: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
