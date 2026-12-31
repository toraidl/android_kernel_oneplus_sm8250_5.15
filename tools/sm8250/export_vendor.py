#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Export and read-back verify one target's archived SM8250 vendor inputs.

The tool only writes a local directory containing vendor files and ROM-side
metadata. It never creates an image or invokes device tools.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any


class ExportError(RuntimeError):
    pass


PROFILE_PATH = Path(__file__).with_name("vendor_archive_profiles.json")

GROUPS = (
    ("modules", "lib/modules/5.15"),
    ("wifi-etc", "etc/wifi/qca6390"),
    ("wifi-firmware", "firmware/wlan/qca_cld/qca_cld3_wlan"),
    ("init", "etc/init/hw"),
    ("bin", "bin"),
)


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_profiles() -> dict[str, dict[str, Any]]:
    document = json.loads(PROFILE_PATH.read_text())
    if document.get("schema_version") != 1 or not isinstance(document.get("profiles"), dict):
        raise ExportError("unsupported vendor archive profile file")
    profiles = document["profiles"]
    if set(profiles) != {"findx3", "kebab"}:
        raise ExportError("vendor archive profiles must define exactly findx3 and kebab")
    for target, profile in profiles.items():
        if (profile.get("target") != target or not isinstance(profile.get("files"), list)
                or not isinstance(profile.get("assets"), list)):
            raise ExportError(f"malformed archive profile for {target}")
    return profiles


def relpath(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or any(part in ("", ".", "..") for part in path.parts):
        raise ExportError(f"unsafe relative path: {value!r}")
    return path


def load_manifest_api() -> Any:
    try:
        import module_manifest  # type: ignore[import-not-found]
    except ImportError as error:
        raise ExportError(
            "tools/sm8250/module_manifest.py is required; apply the coordinated #06 commit first"
        ) from error
    return module_manifest


def extractor_is_local_elf(path: Path) -> None:
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ExportError(f"extract.erofs is not an executable file: {path}")
    if path.open("rb").read(4) != b"\x7fELF":
        raise ExportError("extractor must be the local extract.erofs ELF binary")


def run_extract(extractor: Path, image: Path, args: list[str], log_path: Path) -> None:
    command = [str(extractor), "-i", str(image), *args]
    with log_path.open("xb") as log:
        log.write(("command=" + shlex.join(command) + "\n").encode())
        log.flush()
        result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=False)
    if result.returncode:
        raise ExportError(f"extract.erofs failed (exit {result.returncode}); see {log_path}")


def source_root(output: Path, profile: dict[str, Any]) -> Path:
    candidate = output / profile["extract_root"]
    if not candidate.is_dir() or candidate.is_symlink():
        raise ExportError(f"extraction root missing or unsafe: {candidate.name}")
    return candidate


def extract_context_rows(path: Path, root_name: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line_number, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) < 2:
            raise ExportError(f"malformed file_contexts line {line_number}")
        pattern, context = fields[0], fields[-1]
        try:
            re.compile(pattern)
        except re.error as error:
            raise ExportError(f"unsupported file_contexts pattern at line {line_number}: {error}") from error
        rows.append({"pattern": pattern, "context": context, "line": raw, "line_number": str(line_number)})
    if not rows:
        raise ExportError(f"empty file_contexts: {path.name}")
    if not any(row["pattern"].startswith("/" + root_name) for row in rows):
        raise ExportError(f"file_contexts does not name the expected archive root {root_name}")
    return rows


def extract_fs_rows(path: Path, root_name: str) -> dict[str, dict[str, str]]:
    rows: dict[str, dict[str, str]] = {}
    for line_number, raw in enumerate(path.read_text().splitlines(), 1):
        fields = raw.split()
        if not fields:
            continue
        prefix = root_name + "/"
        if fields[0] in (root_name, root_name + "/"):
            rel = "."
        elif fields[0].startswith(prefix):
            rel = fields[0][len(prefix):]
        else:
            continue
        if rel in rows:
            raise ExportError(f"duplicate fs_config path at line {line_number}: {rel}")
        if len(fields) < 4:
            raise ExportError(f"malformed fs_config line {line_number}: {raw}")
        if rel != ".":
            relpath(rel)
        if not re.fullmatch(r"0[0-7]{3}", fields[3]):
            raise ExportError(f"invalid fs_config mode at line {line_number}: {fields[3]}")
        rows[rel] = {
            "uid": fields[1],
            "gid": fields[2],
            "mode": fields[3],
            "extra": " ".join(fields[4:]),
            "line": raw,
            "line_number": str(line_number),
        }
    if not rows:
        raise ExportError(f"empty or unmatched fs_config: {path.name}")
    return rows


def normalize_context(pattern: str, root_name: str) -> str:
    prefix = "/" + root_name
    if not pattern.startswith(prefix) or (len(pattern) > len(prefix) and pattern[len(prefix)] not in "/("):
        raise ExportError(f"file_contexts path does not belong to source root {root_name}: {pattern}")
    return "/vendor" + pattern[len(prefix):]


def file_metadata(
    rel: str,
    source: Path,
    root_name: str,
    fs_rows: dict[str, dict[str, str]],
    context_rows: list[dict[str, str]],
    pinned: dict[str, Any] | None = None,
) -> dict[str, Any]:
    relpath(rel)
    if not source.exists() or source.is_symlink():
        raise ExportError(f"required same-target input missing or unsafe: {rel}")
    fs = fs_rows.get(rel)
    if fs is None:
        raise ExportError(f"fs_config has no row for {rel}; refusing to infer vendor uid/gid/mode")
    source_path = "/" + root_name + "/" + rel
    matches = []
    for row in context_rows:
        if re.fullmatch(row["pattern"], source_path):
            matches.append(row)
    labels = sorted({row["context"] for row in matches})
    if not matches or len(labels) != 1:
        raise ExportError(f"file_contexts has no unique label for {rel}: {labels}")
    st = source.stat()
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise ExportError(f"unsupported source file type for {rel}")
    match = matches[-1]
    result = {
        "status": "VERIFIED",
        "uid": int(fs["uid"], 10),
        "gid": int(fs["gid"], 10),
        "mode": fs["mode"],
        "fs_config_line": fs["line"],
        "selinux_context": labels[0],
        "file_contexts_rule": match["line"],
        "file_contexts_line": int(match["line_number"]),
        "host_mode_observed_only": format(stat.S_IMODE(st.st_mode), "04o"),
        "host_mode_is_not_vendor_metadata": True,
    }
    if pinned:
        actual = {
            "uid": result["uid"],
            "gid": result["gid"],
            "mode": result["mode"],
            "context": result["selinux_context"],
        }
        for field, value in actual.items():
            if value != pinned[field]:
                raise ExportError(f"source metadata mismatch for {rel}: {field}={value!r}, expected {pinned[field]!r}")
    return result


def safe_read(root: Path, rel: str) -> bytes:
    p = root.joinpath(*relpath(rel).parts)
    resolved_root = root.resolve()
    if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(resolved_root):
        raise ExportError(f"missing or unsafe source file: {rel}")
    return p.read_bytes()


def module_name_set(module_manifest: dict[str, Any]) -> set[str]:
    files = module_manifest.get("files")
    if not isinstance(files, list):
        raise ExportError("module_manifest.files must be an ordered list")
    names: set[str] = set()
    for entry in files:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            raise ExportError("invalid module_manifest.files entry")
        path = relpath(entry["path"])
        if path.suffix == ".ko":
            if len(path.parts) != 1:
                raise ExportError(f"nested vendor module path is not supported: {path}")
            names.add(path.name)
    if not names:
        raise ExportError("module manifest has no .ko files")
    return names


def parse_init_services(rc_text: str) -> list[dict[str, Any]]:
    services = []
    for line_number, line in enumerate(rc_text.splitlines(), 1):
        if not line.lstrip().startswith("service "):
            continue
        try:
            tokens = shlex.split(line, comments=True, posix=True)
        except ValueError as error:
            raise ExportError(f"cannot parse init service line {line_number}: {error}") from error
        if len(tokens) < 3 or tokens[2] != "/vendor/bin/vendor_modprobe.sh":
            continue
        modules_dir = None
        names = []
        i = 3
        while i < len(tokens):
            token = tokens[i]
            if token == "-a":
                i += 1
            elif token == "-d":
                if i + 1 >= len(tokens):
                    raise ExportError(f"missing -d argument on init line {line_number}")
                modules_dir = tokens[i + 1]
                i += 2
            elif token.startswith("-"):
                raise ExportError(f"unsupported vendor_modprobe option {token} on line {line_number}")
            else:
                names.append(token if token.endswith(".ko") else token + ".ko")
                i += 1
        if modules_dir != "/vendor/lib/modules/5.15":
            raise ExportError(f"target init service uses unexpected module dir on line {line_number}: {modules_dir}")
        if not names:
            raise ExportError(f"empty module list on init service line {line_number}")
        services.append({"service": tokens[1], "line": line_number, "modules": names})
    if not services:
        raise ExportError("target init rc has no vendor_modprobe.sh services")
    return services


def validate_module_graph(api: Any, module_root: Path, manifest: dict[str, Any], rc_text: str) -> dict[str, Any]:
    validation = api.validate_manifest(
        module_root, manifest, expected_target=manifest.get("target"),
        expected_partition="vendor", expected_image_sha256=manifest.get("source", {}).get("image_sha256"),
    )
    if not isinstance(validation, dict) or validation.get("ok") is not True:
        raise ExportError(f"source module manifest validation failed: {validation}")
    load_result = api.parse_modules_load((module_root / "modules.load").read_bytes())
    dep_result = api.parse_modules_dep((module_root / "modules.dep").read_bytes())
    if load_result.get("issues") or dep_result.get("issues"):
        raise ExportError(f"invalid modules.load/modules.dep: load={load_result.get('issues')} dep={dep_result.get('issues')}")
    load_order = load_result.get("items")
    dep_entries = dep_result.get("entries")
    if not isinstance(load_order, list) or not isinstance(dep_entries, list):
        raise ExportError("module_manifest parser returned an unsupported load/dep structure")
    modules = module_name_set(manifest)
    dep_map: dict[str, list[str]] = {}
    for row in dep_entries:
        if not isinstance(row, dict) or not isinstance(row.get("module"), str) or not isinstance(row.get("depends"), list):
            raise ExportError(f"invalid modules.dep entry: {row}")
        name = row["module"]
        relpath(name)
        if name in dep_map:
            raise ExportError(f"duplicate modules.dep entry: {name}")
        dep_map[name] = row["depends"]
    for name in modules:
        if name not in dep_map:
            raise ExportError(f"module absent from modules.dep: {name}")
    for name, dependencies in dep_map.items():
        if name not in modules:
            raise ExportError(f"modules.dep names an absent module: {name}")
        if len(dependencies) != len(set(dependencies)):
            raise ExportError(f"duplicate dependency for {name}")
        for dependency in dependencies:
            if dependency not in modules:
                raise ExportError(f"unresolved dependency {dependency} referenced by {name}")
    if len(load_order) != len(set(load_order)):
        raise ExportError("modules.load contains duplicate entries")
    for name in load_order:
        if name not in modules or name not in dep_map:
            raise ExportError(f"modules.load names an absent or unindexed module: {name}")

    services = parse_init_services(rc_text)
    service_modules = []
    service_order_inversions = []
    for service in services:
        positions = {name: index for index, name in enumerate(service["modules"])}
        for name in service["modules"]:
            if name not in modules or name not in dep_map:
                raise ExportError(f"init service {service['service']} references absent module {name}")
            for dependency in dep_map[name]:
                if dependency in positions and positions[dependency] > positions[name]:
                    service_order_inversions.append({
                        "service": service["service"],
                        "module": name,
                        "dependency": dependency,
                        "module_index": positions[name],
                        "dependency_index": positions[dependency],
                    })
        service_modules.extend(service["modules"])
    if service_order_inversions:
        raise ExportError(f"target init service violates modules.dep order: {service_order_inversions}")
    overlap = [name for name in load_order if name in set(service_modules)]
    return {
        "status": "VERIFIED",
        "load_order": load_order,
        "modules_dep_entries": len(dep_map),
        "module_count": len(modules),
        "init_services": services,
        "init_service_dependency_inversions": service_order_inversions,
        "modules_load_and_init_overlap": overlap,
        "overlap_interpretation": "recorded as archive behavior; load semantics are not established by offline checks",
        "manifest_validation": validation,
    }


def parse_loader_gate(loader: bytes) -> str | None:
    text = loader.decode("utf-8", errors="strict")
    matches = re.findall(r"'Linux version ([^']+)'", text)
    unique = sorted(set(matches))
    if len(unique) != 1:
        return None
    return unique[0]


def checked_rename_noreplace(source: Path, destination: Path) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    if renameat2 is None:
        raise ExportError("atomic no-replace renameat2 is unavailable on this host")
    renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    renameat2.restype = ctypes.c_int
    at_fdcwd = -100
    rename_noreplace = 1
    result = renameat2(at_fdcwd, os.fsencode(source), at_fdcwd, os.fsencode(destination), rename_noreplace)
    if result != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise ExportError(f"output appeared during export; refusing to overwrite: {destination}")
        raise OSError(error, os.strerror(error), str(destination))


def forbidden_output_root(output: Path) -> None:
    roots = [Path(__file__).resolve().parents[2]]
    resolved = output.resolve(strict=False)
    for root in roots:
        if root.exists() and resolved.is_relative_to(root.resolve()):
            raise ExportError("offline package output must be outside the kernel source repository")


def fsconfig_fragment(rows: dict[str, dict[str, str]], rels: set[str], root_name: str) -> bytes:
    output = []
    for rel in sorted(rels):
        row = rows.get(rel)
        if row is None:
            continue
        normalized = "vendor" if rel == "." else "vendor/" + rel
        fields = [normalized, row["uid"], row["gid"], row["mode"]]
        if row["extra"]:
            fields.extend(row["extra"].split())
        output.append(" ".join(fields))
    if not output:
        raise ExportError(f"no selected rows for fs_config fragment from {root_name}")
    return ("\n".join(output) + "\n").encode()


def file_context_fragment(rows: list[dict[str, str]], rels: set[str], root_name: str) -> bytes:
    output = []
    for rel in sorted(rels):
        source_path = "/" + root_name + ("" if rel == "." else "/" + rel)
        matches = [row for row in rows if re.fullmatch(row["pattern"], source_path)]
        labels = {row["context"] for row in matches}
        if not matches or len(labels) != 1:
            raise ExportError(f"no unique file_contexts row for selected ROM path {rel}: {sorted(labels)}")
        normalized = normalize_context(matches[-1]["pattern"], root_name)
        output.append(f"{normalized} {matches[-1]['context']}")
    if not output:
        raise ExportError(f"no selected file_contexts rows from {root_name}")
    return ("\n".join(output) + "\n").encode()


def source_asset_path(groups: dict[str, Path], rel: str) -> Path:
    if rel.startswith("lib/modules/5.15/") or rel == "lib/modules/5.15":
        return groups["modules"] / rel
    if rel.startswith("etc/wifi/qca6390/"):
        return groups["wifi-etc"] / rel
    if rel.startswith("firmware/wlan/qca_cld/qca_cld3_wlan/"):
        return groups["wifi-firmware"] / rel
    if rel.startswith("etc/init/hw/"):
        return groups["init"] / rel
    if rel.startswith("bin/"):
        return groups["bin"] / rel
    raise ExportError(f"no extraction group for source path: {rel}")


def add_artifact(
    package: Path,
    source: Path,
    rel: str,
    artifact_path: str,
    kind: str,
    installable: bool,
    target: str,
    root_name: str,
    fs_rows: dict[str, dict[str, str]],
    context_rows: list[dict[str, str]],
    pinned_metadata: dict[str, Any],
    expected_sha: str | None = None,
) -> dict[str, Any]:
    source_bytes = source.read_bytes()
    sha = hashlib.sha256(source_bytes).hexdigest()
    if expected_sha and sha != expected_sha:
        raise ExportError(f"source file hash mismatch for {rel}: expected {expected_sha}, got {sha}")
    metadata = file_metadata(rel, source, root_name, fs_rows, context_rows, pinned_metadata)
    dest = package.joinpath(*relpath(artifact_path).parts)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("xb") as stream:
        stream.write(source_bytes)
    source_host_mode = stat.S_IMODE(source.stat().st_mode)
    os.chmod(dest, source_host_mode)
    if digest(dest) != sha:
        raise ExportError(f"output copy hash mismatch for {artifact_path}")
    metadata["host_output_mode"] = format(stat.S_IMODE(dest.stat().st_mode), "04o")
    if metadata["host_output_mode"] != metadata["host_mode_observed_only"]:
        raise ExportError(f"host mode changed during copy: {artifact_path}")
    metadata["host_uid_gid_not_set"] = True
    return {
        "source_path": "vendor/" + rel,
        "artifact_path": artifact_path,
        "sha256": sha,
        "kind": kind,
        "installable": installable,
        "metadata": metadata,
    }


def metadata_rels(artifacts: list[dict[str, Any]], root_name: str) -> set[str]:
    rels: set[str] = set()
    for artifact in artifacts:
        if not artifact["installable"]:
            continue
        rel = artifact["source_path"].removeprefix("vendor/")
        path = PurePosixPath(rel)
        rels.add(rel)
        parent = path.parent
        while parent.parts:
            rels.add(parent.as_posix())
            parent = parent.parent
    return rels


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def verify_package(
    package: Path,
    target: str,
    profile: dict[str, Any],
    api: Any,
    expected_consumption_sha256: str | None = None,
) -> dict[str, Any]:
    if package.is_symlink() or not package.is_dir():
        raise ExportError(f"package is not a real directory: {package}")
    meta_path = package / "rom" / "rom-consumption.json"
    manifest_path = package / "rom" / "module_manifest.json"
    fs_path = package / "rom" / "vendor_fs_config.fragment"
    fc_path = package / "rom" / "vendor_file_contexts.fragment"
    if not all(p.is_file() and not p.is_symlink() for p in (meta_path, manifest_path, fs_path, fc_path)):
        raise ExportError("package metadata files are incomplete")
    metadata = json.loads(meta_path.read_text())
    if metadata.get("schema_version") != 1 or metadata.get("target") != target:
        raise ExportError("package target/schema does not match explicit OPLUS_TARGET")
    if expected_consumption_sha256 and digest(meta_path) != expected_consumption_sha256:
        raise ExportError("rom-consumption.json does not match the out-of-band expected SHA-256")
    if metadata.get("release_ready") is not False or metadata.get("rom_acceptance") != "NOT_RUN":
        raise ExportError("offline exporter cannot certify ROM readiness or device acceptance")
    if metadata.get("profile_sha256") != digest(PROFILE_PATH):
        raise ExportError("package was created from a different vendor archive profile")
    source = metadata.get("source", {})
    if source.get("id") != profile["archive_id"] or source.get("image_sha256") != profile["image_sha256"]:
        raise ExportError("package source archive identity is not the pinned archive for this target")
    module_manifest = metadata.get("module_manifest")
    if (not isinstance(module_manifest, dict) or module_manifest.get("target") != target
            or module_manifest.get("partition") != "vendor"):
        raise ExportError("module manifest target or partition is not locked to this target's vendor")
    manifest_source = module_manifest.get("source")
    if (not isinstance(manifest_source, dict)
            or manifest_source.get("id") != profile["archive_id"]
            or manifest_source.get("image_sha256") != profile["image_sha256"]):
        raise ExportError("module manifest source identity does not match the pinned archive")
    if not isinstance(module_manifest, dict) or json.loads(manifest_path.read_text()) != module_manifest:
        raise ExportError("standalone module manifest differs from ROM metadata")
    pinned_module_files = [(row["path"], row["sha256"], row["kind"]) for row in profile["files"]]
    manifest_files = [(row.get("path"), row.get("sha256"), row.get("kind"))
                      for row in module_manifest.get("files", [])]
    if manifest_files != pinned_module_files:
        raise ExportError("module manifest order or hashes differ from the pinned target profile")
    result = api.validate_manifest(
        package / "vendor/lib/modules/5.15", module_manifest,
        expected_target=target, expected_partition="vendor",
        expected_image_sha256=profile["image_sha256"],
    )
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise ExportError(f"module read-back validation failed: {result}")

    expected_files = {"rom/rom-consumption.json", "rom/module_manifest.json",
                      "rom/vendor_fs_config.fragment", "rom/vendor_file_contexts.fragment"}
    artifacts = metadata.get("artifacts")
    if not isinstance(artifacts, list):
        raise ExportError("package artifact manifest is not an ordered list")
    seen = set()
    for row in artifacts:
        artifact_path = row.get("artifact_path")
        if not isinstance(artifact_path, str) or artifact_path in seen:
            raise ExportError(f"invalid or duplicate artifact path: {artifact_path}")
        seen.add(artifact_path)
        artifact = package.joinpath(*relpath(artifact_path).parts)
        if artifact.is_symlink() or not artifact.is_file():
            raise ExportError(f"read-back artifact missing or unsafe: {artifact_path}")
        if digest(artifact) != row.get("sha256"):
            raise ExportError(f"read-back hash mismatch: {artifact_path}")
        metadata_row = row.get("metadata", {})
        host_mode = metadata_row.get("host_mode_observed_only")
        if host_mode is None or format(stat.S_IMODE(artifact.stat().st_mode), "04o") != host_mode:
            raise ExportError(f"host read-back mode differs from source extraction mode: {artifact_path}")
        if row.get("metadata", {}).get("status") != "VERIFIED":
            raise ExportError(f"artifact metadata is not verified: {artifact_path}")
        if metadata_row.get("host_mode_is_not_vendor_metadata") is not True:
            raise ExportError(f"host mode was misrepresented as vendor metadata: {artifact_path}")
        expected_files.add(artifact_path)
    actual_files = set()
    for path in package.rglob("*"):
        if path.is_symlink():
            raise ExportError(f"package contains a symlink: {path.relative_to(package)}")
        if path.is_file():
            actual_files.add(path.relative_to(package).as_posix())
    if actual_files != expected_files:
        raise ExportError(f"package has extra or missing files: extra={sorted(actual_files-expected_files)} missing={sorted(expected_files-actual_files)}")
    if any(path.suffix.lower() in (".img", ".zip") for path in package.rglob("*")):
        raise ExportError("output package must not contain an image or ZIP")

    hashes = metadata.get("metadata_file_hashes", {})
    for relative, expected in hashes.items():
        path = package.joinpath(*relpath(relative).parts)
        if not path.is_file() or digest(path) != expected:
            raise ExportError(f"ROM metadata read-back hash mismatch: {relative}")
    if digest(fs_path) != hashes.get("rom/vendor_fs_config.fragment"):
        raise ExportError("vendor_fs_config fragment hash does not match")
    if digest(fc_path) != hashes.get("rom/vendor_file_contexts.fragment"):
        raise ExportError("vendor_file_contexts fragment hash does not match")
    expected_artifacts = {
        "vendor/lib/modules/5.15/" + row["path"]: row["sha256"]
        for row in profile["files"]
    }
    expected_artifacts.update({
        "vendor/" + row["path"]: row["sha256"]
        for row in profile["assets"] if row["kind"] != "source-init-rc"
    })
    source_qcom = next(row for row in profile["assets"] if row["kind"] == "source-init-rc")
    target_rc_profile = next(row for row in profile["assets"] if row["kind"] == "target-init-rc")
    expected_artifacts["source-evidence/" + source_qcom["path"]] = source_qcom["sha256"]
    expected_rows = {}
    for row in profile["files"]:
        rel = "lib/modules/5.15/" + row["path"]
        expected_rows["vendor/" + rel] = ("vendor/" + rel, row["kind"], True, row)
    for row in profile["assets"]:
        artifact_path = ("source-evidence/" if row["kind"] == "source-init-rc" else "vendor/") + row["path"]
        expected_rows[artifact_path] = ("vendor/" + row["path"], row["kind"],
                                        row["kind"] != "source-init-rc", row)
    actual_rows = {row["artifact_path"]: row for row in artifacts}
    if {path: row["sha256"] for path, row in actual_rows.items()} != expected_artifacts:
        raise ExportError("artifact set or hashes differ from the pinned target profile")
    for artifact_path, (source_path, kind, installable, expected) in expected_rows.items():
        row = actual_rows[artifact_path]
        actual_meta = row.get("metadata", {})
        if (row.get("source_path"), row.get("kind"), row.get("installable")) != (source_path, kind, installable):
            raise ExportError(f"artifact source or role differs from target profile: {artifact_path}")
        values = (actual_meta.get("uid"), actual_meta.get("gid"), actual_meta.get("mode"), actual_meta.get("selinux_context"))
        pinned_values = (expected["uid"], expected["gid"], expected["mode"], expected["context"])
        if values != pinned_values:
            raise ExportError(f"ROM uid/gid/mode/SELinux context differs from target profile: {artifact_path}")
    blocker_ids = {row.get("id"): row.get("status") for row in metadata.get("known_blockers", [])}
    if blocker_ids.get("q6-mhi-module-crc") != "UNRESOLVED":
        raise ExportError("metadata must retain the unresolved q6/MHI archive CRC finding")
    module_graph = metadata.get("module_graph")
    if not isinstance(module_graph, dict):
        raise ExportError("module graph metadata is missing or malformed")
    overlap = module_graph.get("modules_load_and_init_overlap")
    scheduling_blocker = next(
        (row for row in metadata.get("known_blockers", []) if row.get("id") == "vendor-module-scheduling"),
        None,
    )
    if (not isinstance(overlap, list) or not isinstance(scheduling_blocker, dict)
            or scheduling_blocker.get("status") != "NOT_ESTABLISHED_BY_EXPORTER"
            or scheduling_blocker.get("overlap_count") != len(overlap)
            or module_graph.get("init_service_dependency_inversions") != []):
        raise ExportError("metadata must distinguish verified init dependency order from unverified load scheduling")
    gate = metadata.get("vendor_modprobe", {})
    if gate.get("gate_release") != profile["loader_release_gate"]:
        raise ExportError("vendor_modprobe release gate differs from the pinned target profile")
    if parse_loader_gate((package / "vendor/bin/vendor_modprobe.sh").read_bytes()) != profile["loader_release_gate"]:
        raise ExportError("vendor_modprobe read-back gate does not match the pinned source")
    if metadata.get("init_rc", {}).get("target_rc_sha256") != target_rc_profile["sha256"]:
        raise ExportError("target init rc hash does not match the pinned profile")
    import_line = "import /vendor/" + profile["init_rc"]
    qcom_text = (package / "source-evidence" / source_qcom["path"]).read_text()
    if sum(line.strip() == import_line for line in qcom_text.splitlines()) != 1:
        raise ExportError("source init.qcom.rc does not import the target-specific init rc exactly once")
    if metadata.get("init_rc", {}).get("source_import_line") != import_line:
        raise ExportError("ROM metadata does not name the verified target-specific init import")
    expected_wifi = [
        {"path": "vendor/" + row["path"], "sha256": row["sha256"], "mode": row["mode"],
         "uid": row["uid"], "gid": row["gid"], "selinux_context": row["context"]}
        for row in profile["assets"] if row["kind"] in ("wifi-config", "wifi-firmware-config")
    ]
    if metadata.get("wifi_configs") != expected_wifi:
        raise ExportError("ROM metadata does not preserve both full-path WCNSS inputs")
    return {"status": "VERIFIED", "artifact_count": len(artifacts), "module_validation": result}


def run_export(args: argparse.Namespace, target: str, profile: dict[str, Any], api: Any) -> dict[str, Any]:
    image, extractor, output = args.image, args.extractor, args.output
    if not image.is_file() or image.is_symlink():
        raise ExportError(f"image is not a regular local file: {image}")
    image_sha = digest(image)
    if image_sha != profile["image_sha256"]:
        raise ExportError(f"pinned {target} archive hash mismatch: {image_sha}")
    extractor_is_local_elf(extractor)
    if not output.is_absolute():
        raise ExportError("--output must be an absolute path")
    if output.exists() or output.is_symlink():
        raise ExportError(f"output already exists; refusing to overwrite: {output}")
    if not output.parent.is_dir():
        raise ExportError("--output parent must already exist")
    forbidden_output_root(output)
    logs = output.with_name(output.name + ".logs")
    if logs.exists() or logs.is_symlink():
        raise ExportError(f"log directory already exists; refusing to overwrite: {logs}")
    logs.mkdir(mode=0o700)

    with tempfile.TemporaryDirectory(prefix=".sm8250-vendor-export-", dir=output.parent) as temp_name:
        temp = Path(temp_name)
        meta_out = temp / "full-meta"
        meta_out.mkdir()
        run_extract(extractor, image, ["-x", "--only-cfg", "-o", str(meta_out)], logs / "00-full-metadata.log")
        root_name = profile["extract_root"]
        fs_path = meta_out / "config" / f"{root_name}_fs_config"
        fc_path = meta_out / "config" / f"{root_name}_file_contexts"
        if not fs_path.is_file() or not fc_path.is_file():
            raise ExportError("full --only-cfg extraction did not provide both metadata files")
        fs_rows = extract_fs_rows(fs_path, root_name)
        context_rows = extract_context_rows(fc_path, root_name)
        groups: dict[str, Path] = {}
        for index, (key, erofs_path) in enumerate(GROUPS, 1):
            extracted = temp / f"group-{index:02d}-{key}"
            extracted.mkdir()
            run_extract(extractor, image, ["-X", erofs_path, "-o", str(extracted)], logs / f"{index:02d}-{key}.log")
            groups[key] = source_root(extracted, profile)

        module_root = groups["modules"] / "lib/modules/5.15"
        target_rc_rel = profile["init_rc"]
        target_rc_path = source_asset_path(groups, target_rc_rel)
        qcom_profile = next(row for row in profile["assets"] if row["kind"] == "source-init-rc")
        init_qcom_rel = qcom_profile["path"]
        init_qcom_path = source_asset_path(groups, init_qcom_rel)
        target_rc_text = target_rc_path.read_text()
        import_line = "import /vendor/" + target_rc_rel
        qcom_lines = [line.strip() for line in init_qcom_path.read_text().splitlines() if line.strip() == import_line]
        if len(qcom_lines) != 1:
            raise ExportError(f"init.qcom.rc must import exactly once: {import_line}")

        for row in profile["files"]:
            source = module_root / str(relpath(row["path"]))
            if not source.is_file() or digest(source) != row["sha256"]:
                raise ExportError(f"pinned {target} module-tree hash mismatch: {row['path']}")
        for row in profile["assets"]:
            source = source_asset_path(groups, row["path"])
            if not source.is_file() or digest(source) != row["sha256"]:
                raise ExportError(f"pinned {target} input hash mismatch: {row['path']}")

        module_manifest = api.build_manifest(
            module_root, target, partition="vendor",
            source_id=profile["archive_id"], image_sha256=image_sha,
        )
        if module_manifest.get("target") != target or module_manifest.get("partition") != "vendor":
            raise ExportError("module_manifest API returned the wrong target or partition")
        manifest_files = [(row.get("path"), row.get("sha256"), row.get("kind"))
                          for row in module_manifest.get("files", [])]
        pinned_files = [(row["path"], row["sha256"], row["kind"]) for row in profile["files"]]
        if manifest_files != pinned_files:
            raise ExportError("module_manifest files differ from the pinned ordered target profile")
        graph = validate_module_graph(api, module_root, module_manifest, target_rc_text)

        temp_package = temp / "package"
        temp_package.mkdir()
        artifacts: list[dict[str, Any]] = []
        profile_files = {row["path"]: row for row in profile["files"]}
        for entry in module_manifest["files"]:
            rel_module = str(relpath(entry["path"]))
            row = profile_files[rel_module]
            rel_vendor = "lib/modules/5.15/" + rel_module
            artifacts.append(add_artifact(
                temp_package, module_root / rel_module, rel_vendor, "vendor/" + rel_vendor,
                row["kind"], True, target, root_name, fs_rows, context_rows, row, row["sha256"],
            ))

        for row in profile["assets"]:
            if row["kind"] == "source-init-rc":
                continue
            rel = row["path"]
            artifacts.append(add_artifact(
                temp_package, source_asset_path(groups, rel), rel, "vendor/" + rel,
                row["kind"], True, target, root_name, fs_rows, context_rows, row, row["sha256"],
            ))
        artifacts.append(add_artifact(
            temp_package, init_qcom_path, init_qcom_rel,
            "source-evidence/" + init_qcom_rel, "source-init-rc", False,
            target, root_name, fs_rows, context_rows, qcom_profile, qcom_profile["sha256"],
        ))

        selected_rels = metadata_rels(artifacts, root_name)
        rom_dir = temp_package / "rom"
        rom_dir.mkdir()
        (rom_dir / "vendor_fs_config.fragment").write_bytes(fsconfig_fragment(fs_rows, selected_rels, root_name))
        (rom_dir / "vendor_file_contexts.fragment").write_bytes(file_context_fragment(context_rows, selected_rels, root_name))
        (rom_dir / "module_manifest.json").write_text(json.dumps(module_manifest, indent=2, sort_keys=True) + "\n")

        loader_profile = next(row for row in profile["assets"] if row["kind"] == "vendor-module-loader")
        loader_gate = parse_loader_gate(safe_read(groups["bin"], loader_profile["path"]))
        if loader_gate != profile["loader_release_gate"]:
            raise ExportError("vendor_modprobe release gate differs from the pinned profile")
        if args.expected_kernel_release is None:
            gate_status = "UNVERIFIED"
        elif loader_gate == args.expected_kernel_release:
            gate_status = "VERIFIED"
        else:
            gate_status = "MISMATCH"
        metadata_file_hashes = {
            "rom/vendor_fs_config.fragment": digest(rom_dir / "vendor_fs_config.fragment"),
            "rom/vendor_file_contexts.fragment": digest(rom_dir / "vendor_file_contexts.fragment"),
            "rom/module_manifest.json": digest(rom_dir / "module_manifest.json"),
        }
        loader_artifact = next(row for row in artifacts if row["source_path"] == "vendor/" + loader_profile["path"])
        metadata = {
            "schema_version": 1,
            "target": target,
            "device_label": profile["device_label"],
            "profile_sha256": digest(PROFILE_PATH),
            "bundle_state": "OFFLINE_EXPORT_INTEGRITY_VERIFIED",
            "rom_acceptance": "NOT_RUN",
            "release_ready": False,
            "source": {
                "id": profile["archive_id"],
                "image_name": image.name,
                "image_sha256": image_sha,
                "archive_sha256_verified": True,
                "absolute_source_path_recorded": False,
                "extract_root": root_name,
            },
            "source_metadata": {
                "vendor_fs_config_sha256": digest(fs_path),
                "vendor_file_contexts_sha256": digest(fc_path),
                "fs_config_rows": len(fs_rows),
                "file_contexts_rows": len(context_rows),
                "mode_and_context_source": "full extract.erofs --only-cfg sidecars",
            },
            "artifacts": artifacts,
            "metadata_file_hashes": metadata_file_hashes,
            "module_manifest": module_manifest,
            "module_graph": graph,
            "vendor_modprobe": {
                "path": "/vendor/bin/vendor_modprobe.sh",
                "sha256": loader_profile["sha256"],
                "gate_release": loader_gate,
                "expected_kernel_release": args.expected_kernel_release,
                "gate_status": gate_status,
                "gate_behavior": "execs /vendor/bin/modprobe only for one exact /proc/version release string",
                "mode_uid_gid_label": loader_artifact["metadata"],
            },
            "init_rc": {
                "target_rc": "vendor/" + target_rc_rel,
                "target_rc_sha256": next(
                    row["sha256"] for row in profile["assets"] if row["kind"] == "target-init-rc"
                ),
                "imported_by_source_init_qcom": True,
                "source_init_qcom_sha256": qcom_profile["sha256"],
                "source_import_line": import_line,
            },
            "wifi_configs": [
                {"path": "vendor/" + row["path"], "sha256": row["sha256"],
                 "mode": row["mode"], "uid": row["uid"], "gid": row["gid"],
                 "selinux_context": row["context"]}
                for row in profile["assets"] if row["kind"] in ("wifi-config", "wifi-firmware-config")
            ],
            "known_blockers": [
                {
                    "id": "q6-mhi-module-crc",
                    "status": "UNRESOLVED",
                    "evidence": "docs/sm8250-migration/03b-archive-crcs.md",
                    "summary": "Archived q6_dlkm.ko imports four MHI symbols with CRC values that differ from the archived mhi.ko exports; this exporter does not repair or waive version checks.",
                },
                {
                    "id": "vendor-module-scheduling",
                    "status": "NOT_ESTABLISHED_BY_EXPORTER",
                    "overlap_count": len(graph["modules_load_and_init_overlap"]),
                    "summary": "The target init services list modules also present in modules.load. Their combined runtime scheduling and duplicate-load behavior are not established by offline archive checks.",
                },
                {
                    "id": "kernel-release-and-runtime-acceptance",
                    "status": "NOT_ESTABLISHED_BY_EXPORTER",
                    "summary": "The exact vendor_modprobe release gate, file hashes, or ROM metadata do not prove ABI compatibility, installation, boot, or device behavior.",
                },
            ],
        }
        write_json(rom_dir / "rom-consumption.json", metadata)
        initial_readback = verify_package(temp_package, target, profile, api)
        metadata["readback"] = initial_readback
        write_json(rom_dir / "rom-consumption.json", metadata)
        bound_sha = digest(rom_dir / "rom-consumption.json")
        verified = verify_package(temp_package, target, profile, api, bound_sha)
        checked_rename_noreplace(temp_package, output)
        with (logs / "rom-consumption.sha256").open("x") as binding:
            binding.write(bound_sha + "  rom/rom-consumption.json\n")
        return {**verified, "rom_consumption_sha256": bound_sha,
                "binding_file": str(logs / "rom-consumption.sha256")}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    export_parser = commands.add_parser("export", help="export a pinned archived vendor input")
    export_parser.add_argument("--image", type=Path, required=True)
    export_parser.add_argument("--extractor", type=Path, required=True)
    export_parser.add_argument("--output", type=Path, required=True)
    export_parser.add_argument("--expected-kernel-release")
    verify_parser = commands.add_parser("verify", help="read-back verify an existing local export")
    verify_parser.add_argument("--package", type=Path, required=True)
    verify_parser.add_argument("--expected-consumption-sha256", required=True)
    args = parser.parse_args()
    target = os.environ.get("OPLUS_TARGET")
    try:
        profiles = load_profiles()
    except (ExportError, OSError, json.JSONDecodeError, KeyError, TypeError) as error:
        parser.error(f"cannot load vendor archive profiles: {error}")
    if target not in profiles:
        parser.error("OPLUS_TARGET must be explicitly set to findx3 or kebab")
    try:
        api = load_manifest_api()
        if args.command == "export":
            result = run_export(args, target, profiles[target], api)
            print(json.dumps({"target": target, "output": str(args.output), **result}, sort_keys=True))
        else:
            result = verify_package(args.package, target, profiles[target], api,
                                    args.expected_consumption_sha256)
            print(json.dumps({"target": target, "package": str(args.package), **result}, sort_keys=True))
    except (ExportError, OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
