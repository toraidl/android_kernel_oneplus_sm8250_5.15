#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate the shared SM8250 core output before an external module build."""

import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path


EXPECTED_KMI_SHA256 = "820d01975a373c60537c8a80ea48c24a859794360948e634619db93b07dfd02c"
BASE_CORE_ARTIFACTS = (
    "arch/arm64/boot/Image",
    "vmlinux",
    "vmlinux.symvers",
    "Module.symvers",
    "include/config/kernel.release",
    ".config",
)
KMI_CORE_ARTIFACTS = BASE_CORE_ARTIFACTS + ("abi_symbollist.raw",)
ALLOWED_POST_CORE_PATHS = {
    "README.md",
    "CONTRIBUTING.md",
    "OplusKernelEnvConfig.mk",
    "build.sh",
}
ALLOWED_POST_CORE_PREFIXES = (
    "oplus/",
    "qcom/",
    "boards/",
    "tools/sm8250/",
)
REQUIRED_CONFIG = (
    "MODVERSIONS",
    "CFI_CLANG",
    "LTO_CLANG_THIN",
    "MODULES",
    "MODULE_SIG_ALL",
    "MODULE_SCMVERSION",
)


def fail(message):
    raise RuntimeError(message)


def run(command):
    return subprocess.run(
        command,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ).stdout


def read_metadata(path):
    values = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line or "=" not in line:
            fail("invalid core metadata line {}".format(number))
        key, value = line.split("=", 1)
        if key in values:
            fail("duplicate core metadata key: {}".format(key))
        values[key] = value
    return values


def required(values, key):
    value = values.get(key)
    if value is None or value == "":
        fail("core metadata is missing {}".format(key))
    return value


def config_value(config_text, key):
    prefix = "CONFIG_{}=".format(key)
    for line in config_text.splitlines():
        if line.startswith(prefix):
            return line.split("=", 1)[1].strip().strip('"')
    return None


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_source_delta(root, core_commit, current_head):
    changed = set()
    for command in (
        ["git", "-C", str(root), "diff", "--name-only", "-z", core_commit, current_head],
        ["git", "-C", str(root), "diff", "--name-only", "-z", "HEAD"],
        ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard", "-z"],
    ):
        changed.update(item.decode("utf-8") for item in run(command).split(b"\0") if item)
    unexpected = sorted(
        path for path in changed
        if path not in ALLOWED_POST_CORE_PATHS
        and not any(path.startswith(prefix) for prefix in ALLOWED_POST_CORE_PREFIXES)
    )
    if unexpected:
        fail("core source changed since its build: {}".format(", ".join(unexpected)))


def verify_artifacts(out_dir, expected_artifacts):
    manifest = out_dir / "SHA256SUMS"
    if manifest.is_symlink() or not manifest.is_file():
        fail("core SHA256SUMS is missing: {}".format(manifest))
    values = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if not match:
            fail("invalid core SHA256SUMS entry: {!r}".format(line))
        digest, relative = match.groups()
        if relative in values:
            fail("duplicate core SHA256SUMS path: {}".format(relative))
        values[relative] = digest
    if set(values) != set(expected_artifacts):
        missing = sorted(set(expected_artifacts) - set(values))
        extra = sorted(set(values) - set(expected_artifacts))
        fail("core SHA256SUMS file set mismatch (missing={}, extra={})".format(missing, extra))
    for relative, expected in values.items():
        path = out_dir / relative
        if path.is_symlink() or not path.is_file():
            fail("core artifact is missing: {}".format(path))
        actual = sha256_file(path)
        if actual != expected:
            fail("core artifact checksum mismatch: {}".format(relative))
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel-out", required=True, help="verified core O= output")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[2]
    requested_out = Path(args.kernel_out)
    if not requested_out.is_absolute():
        fail("KDIR must be an absolute path to the verified core output")
    if not re.fullmatch(r"/[A-Za-z0-9_./+-]+", str(requested_out)):
        fail("KDIR contains shell-sensitive characters: {}".format(requested_out))
    out_dir = requested_out.resolve()
    if not out_dir.is_dir():
        fail("core output directory does not exist: {}".format(out_dir))

    metadata_path = out_dir / "build-metadata.txt"
    if metadata_path.is_symlink() or not metadata_path.is_file():
        fail("core build metadata is missing: {}".format(metadata_path))
    metadata = read_metadata(metadata_path)
    source_root = Path(required(metadata, "source_root")).resolve()
    if source_root != root:
        fail("core was built from a different source tree: {}".format(source_root))
    recorded_out = Path(required(metadata, "out")).resolve()
    if recorded_out != out_dir:
        fail("core metadata output path does not match KDIR")
    if required(metadata, "source_worktree_clean") != "true":
        fail("core build did not start from a clean source worktree")
    if required(metadata, "source_worktree_clean_after_build") != "true":
        fail("core build did not finish with a clean source worktree")
    if required(metadata, "source_commit_after") != required(metadata, "source_commit"):
        fail("core source commit changed during the build")
    if required(metadata, "build_targets") != "Image modules":
        fail("core build did not produce the required Image/modules targets")
    if required(metadata, "arch") != "arm64" or required(metadata, "llvm") != "1":
        fail("core metadata does not describe the expected arm64 LLVM build")
    if required(metadata, "llvm_ias") != "1":
        fail("core build did not use LLVM integrated assembler")

    core_commit = required(metadata, "source_commit")
    if not re.fullmatch(r"[0-9a-f]{40}", core_commit):
        fail("invalid core source commit: {}".format(core_commit))
    run(["git", "-C", str(root), "cat-file", "-e", core_commit + "^{commit}"])
    current_head = run(["git", "-C", str(root), "rev-parse", "HEAD"]).decode().strip()
    run(["git", "-C", str(root), "merge-base", "--is-ancestor", core_commit, current_head])
    verify_source_delta(root, core_commit, current_head)

    defconfig = root / "arch/arm64/configs/vendor/sm8250_515_defconfig"
    defconfig_bytes = defconfig.read_bytes()
    if hashlib.sha256(defconfig_bytes).hexdigest() != required(metadata, "defconfig_sha256"):
        fail("core defconfig hash does not match this tree")

    config_path = out_dir / ".config"
    if config_path.is_symlink() or not config_path.is_file():
        fail("core .config is missing or is not a regular file")
    config_bytes = config_path.read_bytes()
    if hashlib.sha256(config_bytes).hexdigest() != required(metadata, "config_sha256"):
        fail("core .config hash does not match metadata")
    config_text = config_bytes.decode("utf-8")
    for key in REQUIRED_CONFIG:
        if config_value(config_text, key) != "y":
            fail("CONFIG_{} must remain enabled in the core .config".format(key))

    trim_unused_ksyms = config_value(config_text, "TRIM_UNUSED_KSYMS") == "y"
    if trim_unused_ksyms:
        placeholder = b'CONFIG_UNUSED_KSYMS_WHITELIST="android/abi_symbollist.raw"'
        if defconfig_bytes.count(placeholder) != 1:
            fail("defconfig whitelist placeholder is missing or duplicated")
        expected_config = defconfig_bytes.replace(
            placeholder,
            'CONFIG_UNUSED_KSYMS_WHITELIST="{}/abi_symbollist.raw"'.format(out_dir).encode(),
        )
        if config_bytes != expected_config:
            fail("core .config differs from this defconfig beyond its O= whitelist path")
        if config_value(config_text, "UNUSED_KSYMS_WHITELIST") != str(out_dir / "abi_symbollist.raw"):
            fail("core .config does not point to its O= KMI whitelist")

        if required(metadata, "kmi_whitelist_expected_sha256") != EXPECTED_KMI_SHA256:
            fail("core metadata uses an unexpected KMI whitelist digest")
        whitelist = out_dir / "abi_symbollist.raw"
        if whitelist.is_symlink() or not whitelist.is_file():
            fail("core KMI whitelist is missing or is not a regular file")
        whitelist_digest = hashlib.sha256(whitelist.read_bytes()).hexdigest()
        if whitelist_digest != EXPECTED_KMI_SHA256:
            fail("core KMI whitelist hash does not match the pinned symbol set")
        if required(metadata, "kmi_whitelist_sha256") != EXPECTED_KMI_SHA256:
            fail("core metadata KMI hash is incorrect")
        if len(whitelist.read_text(encoding="utf-8").splitlines()) != 8648:
            fail("core KMI whitelist has an unexpected symbol count")
        expected_artifacts = KMI_CORE_ARTIFACTS
    else:
        if config_value(config_text, "SM8250_SOC_DRIVERS") != "y":
            fail("CONFIG_SM8250_SOC_DRIVERS must remain enabled when TRIM_UNUSED_KSYMS is disabled")
        if config_bytes != defconfig_bytes:
            fail("core .config differs from this defconfig")
        expected_artifacts = BASE_CORE_ARTIFACTS

    release_path = out_dir / "include/config/kernel.release"
    if release_path.is_symlink() or not release_path.is_file():
        fail("kernel.release is missing or is not a regular file")
    kernel_release = release_path.read_text(encoding="utf-8").strip()
    if kernel_release != required(metadata, "kernel_release"):
        fail("kernel.release file does not match core metadata")
    if not re.fullmatch(r"5\.15\.197-o-g[0-9a-f]{12}", kernel_release):
        fail("unexpected kernel release: {}".format(kernel_release))

    clang_path = Path(required(metadata, "clang_path"))
    if not clang_path.is_absolute() or not re.fullmatch(r"/[A-Za-z0-9_./+-]+", str(clang_path)):
        fail("core clang_path is not a safe absolute path")
    clang_path = clang_path.resolve()
    clang = clang_path / "clang"
    if not clang.is_file() or not clang.stat().st_mode & 0o111:
        fail("core clang executable is missing: {}".format(clang))
    clang_version = subprocess.run(
        [str(clang), "--version"], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ).stdout.decode("utf-8", errors="replace").splitlines()[0]
    if clang_version != required(metadata, "clang_version"):
        fail("clang version no longer matches the core metadata")
    if "14.0.7" not in clang_version or "r450784e" not in clang_version:
        fail("core was not built with the pinned clang-r450784e toolchain")

    hashes = verify_artifacts(out_dir, expected_artifacts)
    identity_inputs = [
        core_commit,
        kernel_release,
        required(metadata, "config_sha256"),
        EXPECTED_KMI_SHA256 if trim_unused_ksyms else "sm8250-builtin",
    ]
    identity_inputs.extend("{}={}".format(path, hashes[path]) for path in expected_artifacts)
    identity = hashlib.sha256(("\n".join(identity_inputs) + "\n").encode()).hexdigest()
    print("core_identity={}".format(identity))
    print("clang_path={}".format(clang_path))
    print("kernel_release={}".format(kernel_release))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print("error: {}".format(error), file=sys.stderr)
        sys.exit(2)
