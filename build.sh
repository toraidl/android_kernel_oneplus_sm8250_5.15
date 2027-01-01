#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Unified build & packaging entry point for SM8250 (Kona) Linux 5.15.
#
# Examples:
#   OPLUS_TARGET=findx3 ./build.sh info
#   OPLUS_TARGET=kebab  ./build.sh info
#   CLANG_PATH=/path/to/clang-r450784e/bin KERNEL_OUT=/tmp/sm8250-core \
#     JOBS=10 ./build.sh core
#   OPLUS_TARGET=kebab  ./build.sh modules
#   OPLUS_TARGET=kebab  ./build.sh extract-stock --boot /path/to/boot.img --dtbo /path/to/dtbo.img

set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REQUESTED_OPLUS_TARGET="${OPLUS_TARGET:-}"
OPLUS_TARGET="${OPLUS_TARGET:-findx3}"
JOBS="${JOBS:-$(nproc --all)}"

usage() {
	cat <<EOF
Usage: OPLUS_TARGET=<board> $0 <command> [args]

Supported OPLUS_TARGET boards:
  findx3    OPPO Find X3 (PEDM00, Project 20061, A-only)
  kebab     OnePlus 8T (KB2000, Project 19805, A/B)

Commands:
  info              List targets, or print the selected target feature matrix
  core              Build shared arm64 Image and modules in a fresh KERNEL_OUT
  modules           Build enabled oplus/ kernel modules against shared KDIR
  qcom-modules      Build enabled qcom/ SoC DLKMs against shared KDIR
  stage-boot-modules  Select board .ko files from --artifact-dir and create a native manifest
  dtb               Build 5.15 DTB (kona-v2.1-<project_id>.dtb) from in-tree devicetree/
                    PSCI cpuidle is enabled by default; pass --disable-psci-cpuidle to opt out
  extract-stock     Unpack stock boot.img and dtbo.img into stock/<target>/
  dt-migrate        Legacy: migrate stock 4.19 DTB to 5.15 and verify with fdtoverlay
                    Kebab opt-in: --disable-gpu-coresight --kernel-config PATH
  pack-boot         Pack with a raw kernel Image or a pinned 5.15 donor boot
                    Use --native-modules with --kernel-image and --vmlinux-symvers
  pack-ak3          Pack & verify dual-device (kebab + findx3) AnyKernel3 zip
  help              Show this message

Environment overrides:
  OPLUS_TARGET, KDIR (verified core O= output), MODULES_OUT, CLANG_PATH,
  KERNEL_OUT, JOBS, DTC, CPP, FDTOVERLAY, STOCK_DIR, DTB_OUT_DIR, MIGRATION_DIR,
  AK3_TEMPLATE, KSU_LKM_DIR, MAGISKBOOT
  OPLUS_FEATURE_SELINUX_ENFORCING, OPLUS_FEATURE_KSU, OPLUS_FEATURE_KMSG_WB
  OPLUS_FEATURE_HYBRIDSWAP
  OPLUS_FEATURE_TOUCH_SYNA, OPLUS_FEATURE_TOUCH_SEC
  OPLUS_FEATURE_CHG_2S_65W, OPLUS_FEATURE_CHG_1S_30W, OPLUS_FEATURE_WIRELESS_CHG
  OPLUS_FEATURE_TRI_STATE_KEY, OPLUS_FEATURE_PM8008
EOF
}

cmd_info() {
	if [[ $# -ne 0 ]]; then
		echo "error: info does not accept positional arguments" >&2
		return 2
	fi
	if [[ -z "$REQUESTED_OPLUS_TARGET" ]]; then
		python3 -B "$ROOT_DIR/tools/sm8250/target_identity.py" --list
		return $?
	fi
	local target
	target="$(require_explicit_target)" || return $?
	python3 -B "$ROOT_DIR/tools/sm8250/target_identity.py" --target "$target" --info
}

require_explicit_target() {
	if [[ -z "$REQUESTED_OPLUS_TARGET" ]]; then
		echo "error: set OPLUS_TARGET explicitly to findx3 or kebab" >&2
		return 2
	fi
	if [[ "$REQUESTED_OPLUS_TARGET" != findx3 && "$REQUESTED_OPLUS_TARGET" != kebab ]]; then
		echo "error: unsupported OPLUS_TARGET: $REQUESTED_OPLUS_TARGET" >&2
		return 2
	fi
	python3 -B "$ROOT_DIR/tools/sm8250/target_identity.py" \
		--target "$REQUESTED_OPLUS_TARGET" --check-environment >/dev/null || return $?
	printf '%s\n' "$REQUESTED_OPLUS_TARGET"
}

cmd_core() {
	if [[ $# -ne 0 ]]; then
		echo "error: core does not accept positional arguments" >&2
		return 2
	fi
	if [[ -z "${CLANG_PATH:-}" ]]; then
		echo "error: CLANG_PATH must point to clang-r450784e/bin" >&2
		return 2
	fi
	if [[ ! -d "$CLANG_PATH" ]]; then
		echo "error: CLANG_PATH is not a directory: $CLANG_PATH" >&2
		return 2
	fi
	local clang_path
	clang_path="$(cd "$CLANG_PATH" && pwd -P)"
	if [[ ! "$clang_path" =~ ^/[A-Za-z0-9_./+-]+$ ]]; then
		echo "error: CLANG_PATH contains unsupported characters: $clang_path" >&2
		return 2
	fi
	export PATH="$clang_path:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	for tool in clang clang++ ld.lld llvm-ar llvm-nm llvm-objcopy llvm-objdump \
		llvm-readelf llvm-strip; do
		if [[ ! -x "$clang_path/$tool" ]]; then
			echo "error: missing toolchain executable: $clang_path/$tool" >&2
			return 2
		fi
	done
	local clang_version
	clang_version="$("$clang_path/clang" --version | head -n 1)"
	if [[ "$clang_version" != *"14.0.7"* || "$clang_version" != *"r450784e"* ]]; then
		echo "error: expected clang 14.0.7 (r450784e), got: $clang_version" >&2
		return 2
	fi
	local target_triple
	target_triple="$("$clang_path/clang" --target=aarch64-linux-gnu -print-target-triple)"
	if [[ "$target_triple" != aarch64-* ]]; then
		echo "error: clang does not provide an AArch64 target: $target_triple" >&2
		return 2
	fi
	for tool in make git python3 perl openssl bc flex bison pahole \
		sha256sum awk sed find tee date head grep cat; do
		if ! command -v "$tool" >/dev/null 2>&1; then
			echo "error: required host tool is missing: $tool" >&2
			return 2
		fi
	done
	if [[ ! "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
		echo "error: JOBS must be a positive integer: $JOBS" >&2
		return 2
	fi

	local requested_out="${KERNEL_OUT:-$ROOT_DIR/out/core}"
	if [[ "$requested_out" != /* ]]; then
		requested_out="$ROOT_DIR/$requested_out"
	fi
	if [[ ! "$requested_out" =~ ^/[A-Za-z0-9_./+-]+$ ]]; then
		echo "error: KERNEL_OUT contains shell-sensitive characters: $requested_out" >&2
		return 2
	fi
	local dirty
	dirty="$(git -C "$ROOT_DIR" status --porcelain --untracked-files=all)"
	if [[ -n "$dirty" ]]; then
		echo "error: source worktree must be clean before building core" >&2
		printf '%s\n' "$dirty" >&2
		return 2
	fi
	mkdir -p "$requested_out"
	local out_dir
	out_dir="$(cd "$requested_out" && pwd -P)"
	if [[ ! "$out_dir" =~ ^/[A-Za-z0-9_./+-]+$ ]]; then
		echo "error: resolved KERNEL_OUT contains shell-sensitive characters: $out_dir" >&2
		return 2
	fi
	case "$out_dir" in
	"$ROOT_DIR"|"$ROOT_DIR/"*)
		case "$out_dir" in
		"$ROOT_DIR/out"|"$ROOT_DIR/out/"*) ;;
		*)
			echo "error: in-tree O= is allowed only under $ROOT_DIR/out" >&2
			return 2
			;;
		esac
		;;
	esac
	if [[ -n "$(find "$out_dir" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
		echo "error: KERNEL_OUT must be empty; select a fresh directory: $out_dir" >&2
		return 2
	fi
	local build_log="$out_dir/build.log"
	exec > >(tee "$build_log") 2>&1
	export ARCH=arm64 LLVM=1 LLVM_IAS=1 CROSS_COMPILE=aarch64-linux-gnu-
	local source_commit source_branch source_epoch build_timestamp
	local kernel_version build_start_epoch build_end_epoch build_elapsed_seconds
	source_commit="$(git -C "$ROOT_DIR" rev-parse HEAD)"
	source_branch="$(git -C "$ROOT_DIR" branch --show-current)"
	source_epoch="$(git -C "$ROOT_DIR" show -s --format=%ct HEAD)"
	build_timestamp="$(date -u -d "@$source_epoch" '+%a %b %e %T UTC %Y')"
	kernel_version="$(make -s -C "$ROOT_DIR" kernelversion)"
	build_start_epoch="$(date +%s)"
	export SOURCE_DATE_EPOCH="$source_epoch"
	export KBUILD_BUILD_TIMESTAMP="$build_timestamp"
	export KBUILD_BUILD_USER=sm8250-builder
	export KBUILD_BUILD_HOST=kernel-build
	export KBUILD_BUILD_VERSION=1

	local defconfig="$ROOT_DIR/arch/arm64/configs/vendor/sm8250_515_defconfig"
	local defconfig_sha256
	defconfig_sha256="$(sha256sum "$defconfig" | awk '{print $1}')"
	echo "=== SM8250 shared core build ==="
	echo "source=$ROOT_DIR"
	echo "source_commit=$source_commit"
	echo "source_branch=$source_branch"
	echo "kernel_version=$kernel_version"
	echo "out=$out_dir"
	echo "build_log=$build_log"
	echo "path=$PATH"
	echo "clang_path=$clang_path"
	echo "clang_version=$clang_version"
	echo "target_triple=$target_triple"
	echo "ld_lld_version=$("$clang_path/ld.lld" --version)"
	echo "llvm_ar_version=$("$clang_path/llvm-ar" --version | head -n 1)"
	echo "llvm_nm_version=$("$clang_path/llvm-nm" --version | head -n 1)"
	echo "jobs=$JOBS"
	echo "defconfig_sha256=$defconfig_sha256"
	echo "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"
	echo "KBUILD_BUILD_TIMESTAMP=$KBUILD_BUILD_TIMESTAMP"
	echo "KBUILD_BUILD_USER=$KBUILD_BUILD_USER"
	echo "KBUILD_BUILD_HOST=$KBUILD_BUILD_HOST"
	cat > "$out_dir/build-metadata.txt" <<EOF
source_root=$ROOT_DIR
source_commit=$source_commit
source_branch=$source_branch
source_worktree_clean=true
kernel_version=$kernel_version
out=$out_dir
build_log=$build_log
path=$PATH
kernel_defconfig=vendor/sm8250_515_defconfig
defconfig_sha256=$defconfig_sha256
clang_path=$clang_path
clang_version=$clang_version
target_triple=$target_triple
arch=$ARCH
llvm=1
llvm_ias=1
cross_compile=$CROSS_COMPILE
jobs=$JOBS
source_date_epoch=$SOURCE_DATE_EPOCH
kbuild_build_timestamp=$KBUILD_BUILD_TIMESTAMP
kbuild_build_user=$KBUILD_BUILD_USER
kbuild_build_host=$KBUILD_BUILD_HOST
kbuild_build_version=$KBUILD_BUILD_VERSION
build_targets=Image modules
EOF

	local make_args=(
		make -C "$ROOT_DIR" O="$out_dir" ARCH=arm64 LLVM=1 LLVM_IAS=1
		CROSS_COMPILE=aarch64-linux-gnu- -j"$JOBS"
	)
	printf '\n=== vendor/sm8250_515_defconfig ===\n'
	"${make_args[@]}" vendor/sm8250_515_defconfig
	local trim_unused_ksyms=0
	if grep -Fxq "CONFIG_TRIM_UNUSED_KSYMS=y" "$out_dir/.config"; then
		trim_unused_ksyms=1
		python3 "$ROOT_DIR/tools/sm8250/prepare_kmi_whitelist.py" --out-dir "$out_dir"
	fi
	printf '\n=== olddefconfig ===\n'
	"${make_args[@]}" olddefconfig
	local -a required_keys=(MODVERSIONS CFI_CLANG LTO_CLANG_THIN MODULES MODULE_SIG_ALL)
	if [[ "$trim_unused_ksyms" -eq 1 ]]; then
		required_keys+=(TRIM_UNUSED_KSYMS)
	else
		required_keys+=(SM8250_SOC_DRIVERS)
	fi
	for key in "${required_keys[@]}"; do
		if ! grep -Fxq "CONFIG_${key}=y" "$out_dir/.config"; then
			echo "error: CONFIG_${key} must remain enabled in $out_dir/.config" >&2
			return 2
		fi
	done
	local config_sha256
	config_sha256="$(sha256sum "$out_dir/.config" | awk '{print $1}')"
	if [[ "$trim_unused_ksyms" -eq 1 ]]; then
		local expected_whitelist="CONFIG_UNUSED_KSYMS_WHITELIST=\"$out_dir/abi_symbollist.raw\""
		if ! grep -Fxq "$expected_whitelist" "$out_dir/.config"; then
			echo "error: O= whitelist path was not retained in .config" >&2
			return 2
		fi
		local whitelist_sha256
		whitelist_sha256="$(sha256sum "$out_dir/abi_symbollist.raw" | awk '{print $1}')"
		cat >> "$out_dir/build-metadata.txt" <<EOF
kmi_whitelist_expected_sha256=820d01975a373c60537c8a80ea48c24a859794360948e634619db93b07dfd02c
config_sha256=$config_sha256
kmi_whitelist_sha256=$whitelist_sha256
EOF
		echo "config_sha256=$config_sha256"
		echo "kmi_whitelist_sha256=$whitelist_sha256"
	else
		cat >> "$out_dir/build-metadata.txt" <<EOF
sm8250_soc_drivers=y
config_sha256=$config_sha256
EOF
		echo "config_sha256=$config_sha256"
	fi

	printf '\n=== Image modules ===\n'
	"${make_args[@]}" Image modules
	build_end_epoch="$(date +%s)"
	build_elapsed_seconds="$((build_end_epoch - build_start_epoch))"
	local source_commit_after dirty_after
	source_commit_after="$(git -C "$ROOT_DIR" rev-parse HEAD)"
	dirty_after="$(git -C "$ROOT_DIR" status --porcelain --untracked-files=all)"
	if [[ "$source_commit_after" != "$source_commit" || -n "$dirty_after" ]]; then
		echo "error: source commit or clean state changed during the build" >&2
		printf 'start_commit=%s\nend_commit=%s\n' "$source_commit" "$source_commit_after" >&2
		printf '%s\n' "$dirty_after" >&2
		return 1
	fi

	local artifact
	for artifact in \
		arch/arm64/boot/Image \
		vmlinux \
		vmlinux.symvers \
		Module.symvers \
		include/config/kernel.release; do
		if [[ ! -s "$out_dir/$artifact" ]]; then
			echo "error: expected core artifact is missing or empty: $out_dir/$artifact" >&2
			return 1
		fi
	done
	local -a sha_artifacts=(
		arch/arm64/boot/Image
		vmlinux
		vmlinux.symvers
		Module.symvers
		include/config/kernel.release
		.config
	)
	if [[ "$trim_unused_ksyms" -eq 1 ]]; then
		sha_artifacts+=(abi_symbollist.raw)
	fi
	{
		cd "$out_dir"
		sha256sum "${sha_artifacts[@]}" > SHA256SUMS
	}
	cat >> "$out_dir/build-metadata.txt" <<EOF
kernel_release=$(cat "$out_dir/include/config/kernel.release")
source_commit_after=$source_commit_after
source_worktree_clean_after_build=true
build_elapsed_seconds=$build_elapsed_seconds
completed_utc=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
module_signing_key=generated under O=/certs; local build artifact only
EOF
	echo "kernel_release=$(cat "$out_dir/include/config/kernel.release")"
	echo "build_elapsed_seconds=$build_elapsed_seconds"
	echo "artifacts=$out_dir"
	echo "SHA256SUMS=$out_dir/SHA256SUMS"
	cat "$out_dir/SHA256SUMS"
}

cmd_modules() {
	local requested_modules="${OPLUS_MODULES:-}"
	local extra_symvers_list=()
	if [[ -n "${EXTRA_SYMVERS:-}" ]]; then
		read -r -a extra_symvers_list <<< "$EXTRA_SYMVERS"
	fi
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--modules|--extra-symvers)
			if [[ $# -lt 2 ]]; then
				echo "error: $1 requires a value" >&2
				return 2
			fi
			case "$1" in
			--modules) requested_modules="$2" ;;
			--extra-symvers) extra_symvers_list+=("$2") ;;
			esac
			shift 2
			;;
		*)
			echo "error: unknown modules argument: $1" >&2
			return 2
			;;
		esac
	done
	if [[ -z "$REQUESTED_OPLUS_TARGET" ]]; then
		echo "error: set OPLUS_TARGET explicitly to findx3 or kebab" >&2
		return 2
	fi
	local target="$REQUESTED_OPLUS_TARGET"
	case "$target" in
	findx3) local project_id=20061 ;;
	kebab) local project_id=19805 ;;
	*) echo "error: unsupported OPLUS_TARGET: $target" >&2; return 2 ;;
	esac
	if [[ "${OPLUS_FEATURE_KMSG_WB:-yes}" != yes ]]; then
		echo "error: this module command requires OPLUS_FEATURE_KMSG_WB=yes" >&2
		return 2
	fi
	if [[ -n "${OPLUS_PROJECT_ID:-}" && "$OPLUS_PROJECT_ID" != "$project_id" ]]; then
		echo "error: OPLUS_PROJECT_ID conflicts with $target (expected $project_id)" >&2
		return 2
	fi
	if [[ -z "${KDIR:-}" ]]; then
		echo "error: KDIR must point to the verified core KERNEL_OUT" >&2
		return 2
	fi
	if [[ "$KDIR" != /* || ! -d "$KDIR" ]]; then
		echo "error: KDIR must be an existing absolute core output directory: $KDIR" >&2
		return 2
	fi
	local kdir
	kdir="$(cd "$KDIR" && pwd -P)"
	if [[ ! "$kdir" =~ ^/[A-Za-z0-9_./+-]+$ ]]; then
		echo "error: KDIR contains unsupported characters: $kdir" >&2
		return 2
	fi
	if [[ -n "${KERNEL_OUT:-}" ]]; then
		local kernel_out_arg="$KERNEL_OUT"
		if [[ "$kernel_out_arg" != /* ]]; then
			kernel_out_arg="$ROOT_DIR/$kernel_out_arg"
		fi
		if [[ ! -d "$kernel_out_arg" ]]; then
			echo "error: KERNEL_OUT does not exist: $kernel_out_arg" >&2
			return 2
		fi
		local kernel_out_canonical
		kernel_out_canonical="$(cd "$kernel_out_arg" && pwd -P)"
		if [[ "$kernel_out_canonical" != "$kdir" ]]; then
			echo "error: KDIR and KERNEL_OUT name different outputs" >&2
			return 2
		fi
	fi
	if [[ ! "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
		echo "error: JOBS must be a positive integer: $JOBS" >&2
		return 2
	fi
	local core_report core_identity clang_path kernel_release
	core_report="$(python3 "$ROOT_DIR/tools/sm8250/verify_core_build.py" --kernel-out "$kdir")" || return $?
	while IFS='=' read -r key value; do
		case "$key" in
		core_identity) core_identity="$value" ;;
		clang_path) clang_path="$value" ;;
		kernel_release) kernel_release="$value" ;;
		esac
	done <<< "$core_report"
	if [[ -z "${core_identity:-}" || -z "${clang_path:-}" || -z "${kernel_release:-}" ]]; then
		echo "error: core verifier returned incomplete identity data" >&2
		return 2
	fi
	if [[ -n "${CLANG_PATH:-}" ]]; then
		if [[ ! -d "$CLANG_PATH" ]]; then
			echo "error: CLANG_PATH is not a directory: $CLANG_PATH" >&2
			return 2
		fi
		local requested_clang
		requested_clang="$(cd "$CLANG_PATH" && pwd -P)"
		if [[ "$requested_clang" != "$clang_path" ]]; then
			echo "error: CLANG_PATH does not match the verified core toolchain: $clang_path" >&2
			return 2
		fi
	fi
	if [[ ! "$clang_path" =~ ^/[A-Za-z0-9_./+-]+$ ]]; then
		echo "error: verified clang path contains unsupported characters" >&2
		return 2
	fi
	export PATH="$clang_path:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	for tool in clang clang++ ld.lld llvm-ar llvm-nm llvm-objcopy llvm-readelf llvm-strip; do
		if [[ ! -x "$clang_path/$tool" ]]; then
			echo "error: missing verified toolchain executable: $clang_path/$tool" >&2
			return 2
		fi
	done
	for tool in make python3 sha256sum modinfo modprobe tee find sort xargs; do
		if ! command -v "$tool" >/dev/null 2>&1; then
			echo "error: required host tool is missing: $tool" >&2
			return 2
		fi
	done
	local modules_root="${MODULES_OUT:-$kdir/oplus-modules}"
	if [[ "$modules_root" != /* ]]; then
		echo "error: MODULES_OUT must be an absolute directory: $modules_root" >&2
		return 2
	fi
	if [[ ! "$modules_root" =~ ^/[A-Za-z0-9_./+-]+$ ]]; then
		echo "error: MODULES_OUT contains unsupported characters: $modules_root" >&2
		return 2
	fi
	mkdir -p "$modules_root"
	modules_root="$(cd "$modules_root" && pwd -P)"
	case "$modules_root/" in
	"$ROOT_DIR/"*)
		case "$modules_root/" in
		"$kdir/"*) ;;
		*) echo "error: MODULES_OUT inside source is allowed only within KDIR" >&2; return 2 ;;
		esac
		;;
	esac
	local module_out="$modules_root/$core_identity/$target"
	local identity_root="$modules_root/$core_identity"
	if [[ -L "$identity_root" ]]; then
		echo "error: core identity output directory must not be a symlink: $identity_root" >&2
		return 2
	fi
	mkdir -p "$identity_root"
	if [[ "$(cd "$identity_root" && pwd -P)" != "$identity_root" ]]; then
		echo "error: core identity output directory resolves outside MODULES_OUT" >&2
		return 2
	fi
	if [[ -e "$module_out" || -L "$module_out" ]]; then
		echo "error: target-specific module output already exists: $module_out" >&2
		return 2
	fi
	if ! mkdir "$module_out"; then
		echo "error: could not claim isolated module output: $module_out" >&2
		return 2
	fi
	local source_copy="$module_out/source"
	local artifacts="$module_out/artifacts"
	mkdir -p "$source_copy" "$artifacts"
	while IFS= read -r -d '' source_path; do
		mkdir -p "$source_copy/$(dirname "$source_path")"
		cp "$ROOT_DIR/$source_path" "$source_copy/$source_path"
	done < <(git -C "$ROOT_DIR" ls-files -z -- OplusKernelEnvConfig.mk boards/ oplus/)
	(
		cd "$source_copy"
		find OplusKernelEnvConfig.mk boards oplus -type f -print0 | sort -z | xargs -0 sha256sum
	) > "$module_out/source-inputs.sha256"
	local core_commit module_source_head
	core_commit="$(sed -n 's/^source_commit=//p' "$kdir/build-metadata.txt")"
	module_source_head="$(git -C "$ROOT_DIR" rev-parse HEAD)"
	if [[ ! "$module_source_head" =~ ^[0-9a-f]{40}$ ]]; then
		echo "error: invalid module source HEAD: $module_source_head" >&2
		return 2
	fi
	local normalized_modules="${requested_modules//,/ }"
	local resolved_subdirs
	resolved_subdirs="$(make --no-print-directory -C "$source_copy/oplus" \
		KDIR="$kdir" \
		OPLUS_TARGET="$target" OPLUS_PROJECT_ID="$project_id" \
		OPLUS_FEATURE_KMSG_WB="${OPLUS_FEATURE_KMSG_WB:-yes}" \
		OPLUS_FEATURE_HYBRIDSWAP="${OPLUS_FEATURE_HYBRIDSWAP:-yes}" \
		OPLUS_MODULES="$normalized_modules" print-subdirs)"
	local subdir_arr=()
	read -r -a subdir_arr <<< "$resolved_subdirs"
	if [[ "${#subdir_arr[@]}" -eq 0 ]]; then
		echo "error: no OPLUS external modules selected" >&2
		return 2
	fi
	local extra_symvers_canonical=()
	local extra_symvers_verify_args=()
	local sym_arg sym_abs
	for sym_arg in "${extra_symvers_list[@]}"; do
		if [[ "$sym_arg" != /* || -L "$sym_arg" || ! -f "$sym_arg" ]]; then
			echo "error: extra symvers must be an existing absolute regular file: $sym_arg" >&2
			return 2
		fi
		sym_abs="$(cd "$(dirname "$sym_arg")" && pwd -P)/$(basename "$sym_arg")"
		extra_symvers_canonical+=("$sym_abs")
		extra_symvers_verify_args+=(--extra-symvers "$sym_abs")
	done
	local extra_symvers_joined="${extra_symvers_canonical[*]:-}"
	local module_scmversion="g${module_source_head:0:12}"
	local selection_csv=""
	local sub
	for sub in "${subdir_arr[@]}"; do
		if [[ ! "$sub" =~ ^[A-Za-z0-9_.-]+$ || ! -d "$source_copy/oplus/$sub" ]]; then
			echo "error: invalid or missing OPLUS module subdir: $sub" >&2
			return 2
		fi
		printf '%s\n' "-$module_scmversion" > "$source_copy/oplus/$sub/.scmversion"
		selection_csv="${selection_csv:+$selection_csv,}oplus/$sub"
	done
	cat > "$module_out/build-metadata.txt" <<EOF
target=$target
project_id=$project_id
core_identity=$core_identity
core_commit=$core_commit
module_source_head=$module_source_head
module_scmversion=$module_scmversion
kernel_out=$kdir
kernel_release=$kernel_release
source_root=$ROOT_DIR
source_copy=$source_copy
clang_path=$clang_path
module_selection=$selection_csv
extra_symvers=$extra_symvers_joined
EOF
	exec > >(tee "$module_out/build.log") 2>&1
	echo "=== SM8250 isolated OPLUS module build ==="
	echo "target=$target"
	echo "project_id=$project_id"
	echo "core_identity=$core_identity"
	echo "kernel_out=$kdir"
	echo "kernel_release=$kernel_release"
	echo "module_output=$module_out"
	echo "module_source_copy=$source_copy"
	echo "clang_path=$clang_path"
	echo "PATH=$PATH"
	echo "jobs=$JOBS"
	(
		cd "$kdir"
		sha256sum -c SHA256SUMS
	)
	make --no-print-directory -C "$source_copy/oplus" \
		KDIR="$kdir" CORE_SRC="$ROOT_DIR" OUT_MODS="$artifacts" \
		OPLUS_TARGET="$target" OPLUS_PROJECT_ID="$project_id" \
		OPLUS_FEATURE_KMSG_WB="${OPLUS_FEATURE_KMSG_WB:-yes}" \
		OPLUS_FEATURE_HYBRIDSWAP="${OPLUS_FEATURE_HYBRIDSWAP:-yes}" \
		OPLUS_MODULES="${subdir_arr[*]}" \
		EXTRA_SYMVERS="$extra_symvers_joined" \
		ARCH=arm64 LLVM=1 LLVM_IAS=1 \
		CROSS_COMPILE=aarch64-linux-gnu- -j"$JOBS" all
	python3 "$ROOT_DIR/tools/sm8250/verify_module_build.py" \
		--kernel-out "$kdir" --module-out "$module_out" \
		--source-copy "$source_copy" --target "$target" \
		--core-identity "$core_identity" --clang-path "$clang_path" \
		"${extra_symvers_verify_args[@]}"
	(
		cd "$kdir"
		sha256sum -c SHA256SUMS
	)
}

cmd_qcom_modules() {
	local requested_modules="${QCOM_MODULES:-}"
	local extra_symvers_list=()
	if [[ -n "${EXTRA_SYMVERS:-}" ]]; then
		read -r -a extra_symvers_list <<< "$EXTRA_SYMVERS"
	fi
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--modules|--extra-symvers)
			if [[ $# -lt 2 ]]; then
				echo "error: $1 requires a value" >&2
				return 2
			fi
			case "$1" in
			--modules) requested_modules="$2" ;;
			--extra-symvers) extra_symvers_list+=("$2") ;;
			esac
			shift 2
			;;
		*)
			echo "error: unknown qcom-modules argument: $1" >&2
			return 2
			;;
		esac
	done
	if [[ -z "$REQUESTED_OPLUS_TARGET" ]]; then
		echo "error: set OPLUS_TARGET explicitly to findx3 or kebab" >&2
		return 2
	fi
	local target="$REQUESTED_OPLUS_TARGET"
	case "$target" in
	findx3) local project_id=20061 ;;
	kebab) local project_id=19805 ;;
	*) echo "error: unsupported OPLUS_TARGET: $target" >&2; return 2 ;;
	esac
	if [[ -z "${KDIR:-}" ]]; then
		echo "error: KDIR must point to the verified core KERNEL_OUT" >&2
		return 2
	fi
	if [[ "$KDIR" != /* || ! -d "$KDIR" ]]; then
		echo "error: KDIR must be an existing absolute core output directory: $KDIR" >&2
		return 2
	fi
	local kdir
	kdir="$(cd "$KDIR" && pwd -P)"
	if [[ ! "$kdir" =~ ^/[A-Za-z0-9_./+-]+$ ]]; then
		echo "error: KDIR contains unsupported characters: $kdir" >&2
		return 2
	fi
	if [[ ! "$JOBS" =~ ^[1-9][0-9]*$ ]]; then
		echo "error: JOBS must be a positive integer: $JOBS" >&2
		return 2
	fi
	local core_report core_identity clang_path kernel_release
	core_report="$(python3 "$ROOT_DIR/tools/sm8250/verify_core_build.py" --kernel-out "$kdir")" || return $?
	while IFS='=' read -r key value; do
		case "$key" in
		core_identity) core_identity="$value" ;;
		clang_path) clang_path="$value" ;;
		kernel_release) kernel_release="$value" ;;
		esac
	done <<< "$core_report"
	if [[ -z "${core_identity:-}" || -z "${clang_path:-}" || -z "${kernel_release:-}" ]]; then
		echo "error: core verifier returned incomplete identity data" >&2
		return 2
	fi
	export PATH="$clang_path:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	local modules_root="${MODULES_OUT:-$kdir/qcom-modules}"
	if [[ "$modules_root" != /* ]]; then
		echo "error: MODULES_OUT must be an absolute directory: $modules_root" >&2
		return 2
	fi
	mkdir -p "$modules_root"
	modules_root="$(cd "$modules_root" && pwd -P)"
	local module_out="$modules_root/$core_identity/$target"
	if [[ -e "$module_out" ]]; then
		echo "error: module output already exists (use a fresh MODULES_OUT): $module_out" >&2
		return 2
	fi
	local source_copy="$module_out/source"
	local artifacts="$module_out/artifacts"
	mkdir -p "$source_copy" "$artifacts"
	while IFS= read -r -d '' source_path; do
		mkdir -p "$source_copy/$(dirname "$source_path")"
		cp "$ROOT_DIR/$source_path" "$source_copy/$source_path"
	done < <(git -C "$ROOT_DIR" ls-files -z -- qcom/)
	if [[ ! -f "$source_copy/qcom/Makefile" ]]; then
		echo "error: qcom/ is not tracked in git yet; stage/commit qcom/ or build directly via make -C qcom" >&2
		return 2
	fi
	(
		cd "$source_copy"
		find qcom -type f -print0 | sort -z | xargs -0 sha256sum
	) > "$module_out/source-inputs.sha256"
	local core_commit module_source_head
	core_commit="$(sed -n 's/^source_commit=//p' "$kdir/build-metadata.txt")"
	module_source_head="$(git -C "$ROOT_DIR" rev-parse HEAD)"
	local normalized_modules="${requested_modules//,/ }"
	local resolved_subdirs
	resolved_subdirs="$(make --no-print-directory -C "$source_copy/qcom" \
		KDIR="$kdir" QCOM_MODULES="$normalized_modules" print-subdirs)"
	local subdir_arr=()
	read -r -a subdir_arr <<< "$resolved_subdirs"
	if [[ "${#subdir_arr[@]}" -eq 0 ]]; then
		echo "error: no QCOM external modules selected" >&2
		return 2
	fi
	if ! grep -Fxq "CONFIG_SM8250_SOC_DRIVERS=y" "$kdir/.config" && \
	   [[ -f "$source_copy/qcom/external_donor.symvers" ]]; then
		extra_symvers_list+=("$source_copy/qcom/external_donor.symvers")
	fi
	local extra_symvers_canonical=()
	local extra_symvers_verify_args=()
	local sym_arg sym_abs
	for sym_arg in "${extra_symvers_list[@]}"; do
		if [[ "$sym_arg" != /* || -L "$sym_arg" || ! -f "$sym_arg" ]]; then
			echo "error: extra symvers must be an existing absolute regular file: $sym_arg" >&2
			return 2
		fi
		sym_abs="$(cd "$(dirname "$sym_arg")" && pwd -P)/$(basename "$sym_arg")"
		extra_symvers_canonical+=("$sym_abs")
		extra_symvers_verify_args+=(--extra-symvers "$sym_abs")
	done
	local extra_symvers_joined="${extra_symvers_canonical[*]:-}"
	local module_scmversion="g${module_source_head:0:12}"
	local selection_csv=""
	local sub
	for sub in "${subdir_arr[@]}"; do
		if [[ ! "$sub" =~ ^[A-Za-z0-9_.-]+$ || ! -d "$source_copy/qcom/$sub" ]]; then
			echo "error: invalid or missing QCOM module subdir: $sub" >&2
			return 2
		fi
		printf '%s\n' "-$module_scmversion" > "$source_copy/qcom/$sub/.scmversion"
		selection_csv="${selection_csv:+$selection_csv,}qcom/$sub"
	done
	cat > "$module_out/build-metadata.txt" <<EOF
target=$target
project_id=$project_id
core_identity=$core_identity
core_commit=$core_commit
module_source_head=$module_source_head
module_scmversion=$module_scmversion
kernel_out=$kdir
kernel_release=$kernel_release
source_root=$ROOT_DIR
source_copy=$source_copy
clang_path=$clang_path
module_selection=$selection_csv
extra_symvers=$extra_symvers_joined
EOF
	exec > >(tee "$module_out/build.log") 2>&1
	echo "=== SM8250 isolated QCOM module build ==="
	(
		cd "$kdir"
		sha256sum -c SHA256SUMS
	)
	make --no-print-directory -C "$source_copy/qcom" \
		KDIR="$kdir" CORE_SRC="$ROOT_DIR" OUT_MODS="$artifacts" \
		QCOM_MODULES="${subdir_arr[*]}" \
		EXTRA_SYMVERS="$extra_symvers_joined" \
		ARCH=arm64 LLVM=1 LLVM_IAS=1 \
		CROSS_COMPILE=aarch64-linux-gnu- -j"$JOBS" all
	python3 "$ROOT_DIR/tools/sm8250/verify_module_build.py" \
		--tree qcom \
		--kernel-out "$kdir" --module-out "$module_out" \
		--source-copy "$source_copy" --target "$target" \
		--core-identity "$core_identity" --clang-path "$clang_path" \
		"${extra_symvers_verify_args[@]}"
	(
		cd "$kdir"
		sha256sum -c SHA256SUMS
	)
}

cmd_extract_stock() {
	local boot_img=""
	local dtbo_img=""
	local stock_dir="${STOCK_DIR:-}"
	local dtc="${DTC:-}"
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--boot|--dtbo|--out|--dtc)
			if [[ $# -lt 2 ]]; then
				echo "error: $1 requires a value" >&2
				return 2
			fi
			case "$1" in
			--boot) boot_img="$2" ;;
			--dtbo) dtbo_img="$2" ;;
			--out) stock_dir="$2" ;;
			--dtc) dtc="$2" ;;
			esac
			shift 2
			;;
		*) echo "error: unknown extract-stock argument: $1" >&2; return 2 ;;
		esac
	done
	local target
	target="$(require_explicit_target)" || return $?
	if [[ -z "$boot_img" || -z "$dtbo_img" ]]; then
		echo "error: --boot and --dtbo are both required" >&2
		return 2
	fi
	stock_dir="${stock_dir:-$ROOT_DIR/stock/$target}"
	local extract_args=(
		"$ROOT_DIR/tools/sm8250/extract_stock.py"
		--board "$target" --boot "$boot_img" --dtbo "$dtbo_img" --out "$stock_dir"
	)
	if [[ -n "$dtc" ]]; then extract_args+=(--dtc "$dtc"); fi
	python3 -B "${extract_args[@]}"
}

cmd_dtb() {
	local out_dir="${DTB_OUT_DIR:-${MIGRATION_DIR:-}}"
	local stock_dir="${STOCK_DIR:-}"
	local dtc="${DTC:-}"
	local cpp="${CPP:-}"
	local fdtoverlay="${FDTOVERLAY:-}"
	local stock_dtbo=""
	local enable_psci_cpuidle=1
	local cpuidle_apss_param=""
	local -a extra_args=()
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--out-dir|--stock-dir|--dtc|--cpp|--fdtoverlay|--stock-dtbo|--cpuidle-apss-param|--kernel-config)
			if [[ $# -lt 2 ]]; then
				echo "error: $1 requires a value" >&2
				return 2
			fi
			case "$1" in
			--out-dir) out_dir="$2" ;;
			--stock-dir) stock_dir="$2" ;;
			--dtc) dtc="$2" ;;
			--cpp) cpp="$2" ;;
			--fdtoverlay) fdtoverlay="$2" ;;
			--stock-dtbo) stock_dtbo="$2" ;;
			--cpuidle-apss-param) cpuidle_apss_param="$2" ;;
			--kernel-config) extra_args+=("$1" "$2") ;;
			esac
			shift 2
			;;
		--enable-psci-cpuidle) enable_psci_cpuidle=1; shift ;;
		--disable-psci-cpuidle) enable_psci_cpuidle=0; shift ;;
		--disable-gpu-coresight) extra_args+=("$1"); shift ;;
		*) echo "error: unknown dtb argument: $1" >&2; return 2 ;;
		esac
	done
	local target
	target="$(require_explicit_target)" || return $?
	local project_id
	case "$target" in
	findx3) project_id=20061 ;;
	kebab)  project_id=19805 ;;
	*) echo "error: unsupported OPLUS_TARGET: $target" >&2; return 2 ;;
	esac
	out_dir="${out_dir:-$ROOT_DIR/out/$target/dtb}"
	if [[ "$out_dir" != /* ]]; then out_dir="$ROOT_DIR/$out_dir"; fi
	if [[ -n "$stock_dir" && "$stock_dir" != /* ]]; then stock_dir="$ROOT_DIR/$stock_dir"; fi
	local dtb_args=(
		"$ROOT_DIR/tools/sm8250/build_dtb.py"
		--board "$target"
		--out-dtb "$out_dir/kona-v2.1-$project_id.dtb"
		--report "$out_dir/dtb-report.json"
	)
	if [[ -n "${KDIR:-}" ]]; then dtb_args+=(--kdir "$KDIR"); fi
	if [[ -n "$dtc" ]]; then dtb_args+=(--dtc "$dtc"); fi
	if [[ -n "$cpp" ]]; then dtb_args+=(--cpp "$cpp"); fi
	if [[ -n "$fdtoverlay" ]]; then dtb_args+=(--fdtoverlay "$fdtoverlay"); fi
	if [[ -n "$stock_dir" ]]; then dtb_args+=(--stock-summary "$stock_dir/stock-summary.json"); fi
	if [[ -n "$stock_dtbo" ]]; then dtb_args+=(--stock-dtbo "$stock_dtbo"); fi
	if [[ "$enable_psci_cpuidle" -eq 1 ]]; then
		dtb_args+=(--enable-psci-cpuidle)
	else
		dtb_args+=(--disable-psci-cpuidle)
	fi
	if [[ -n "$cpuidle_apss_param" ]]; then dtb_args+=(--cpuidle-apss-param "$cpuidle_apss_param"); fi
	python3 -B "${dtb_args[@]}" "${extra_args[@]}"
}

cmd_dt_migrate() {
	local stock_dir="${STOCK_DIR:-}"
	local out_dir="${MIGRATION_DIR:-}"
	local dtc="${DTC:-}"
	local fdtoverlay="${FDTOVERLAY:-}"
	local enable_psci_cpuidle=0
	local cpuidle_apss_param=""
	local -a gpu_args=()
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--stock-dir|--out-dir|--dtc|--fdtoverlay|--cpuidle-apss-param|--kernel-config)
			if [[ $# -lt 2 ]]; then
				echo "error: $1 requires a value" >&2
				return 2
			fi
			case "$1" in
			--stock-dir) stock_dir="$2" ;;
			--out-dir) out_dir="$2" ;;
			--dtc) dtc="$2" ;;
			--fdtoverlay) fdtoverlay="$2" ;;
			--cpuidle-apss-param) cpuidle_apss_param="$2" ;;
			--kernel-config) gpu_args+=("$1" "$2") ;;
			esac
			shift 2
			;;
		--enable-psci-cpuidle) enable_psci_cpuidle=1; shift ;;
		--disable-gpu-coresight) gpu_args+=("$1"); shift ;;
		*) echo "error: unknown dt-migrate argument: $1" >&2; return 2 ;;
		esac
	done
	local target
	target="$(require_explicit_target)" || return $?
	stock_dir="${stock_dir:-$ROOT_DIR/stock/$target}"
	out_dir="${out_dir:-$ROOT_DIR/out/$target/dtb}"
	local migrate_args=(
		"$ROOT_DIR/tools/sm8250/dt_migrate.py"
		--board "$target"
		--stock-summary "$stock_dir/stock-summary.json"
		--out-dtb "$out_dir/kona-5.15-$target.dtb"
		--report "$out_dir/migration-report.json"
	)
	if [[ -n "$dtc" ]]; then migrate_args+=(--dtc "$dtc"); fi
	if [[ -n "$fdtoverlay" ]]; then migrate_args+=(--fdtoverlay "$fdtoverlay"); fi
	if [[ "$enable_psci_cpuidle" -eq 1 ]]; then migrate_args+=(--enable-psci-cpuidle); fi
	if [[ -n "$cpuidle_apss_param" ]]; then migrate_args+=(--cpuidle-apss-param "$cpuidle_apss_param"); fi
	python3 -B "${migrate_args[@]}" "${gpu_args[@]}"
}

cmd_pack_boot() {
	local stock_boot=""
	local base_boot=""
	local donor_boot=""
	local kernel_image=""
	local module_root=""
	local module_manifest=""
	local out_img=""
	local stock_dir="${STOCK_DIR:-}"
	local migration_dir="${DTB_OUT_DIR:-${MIGRATION_DIR:-}}"
	local dtb_override=""
	local dtb_report_override=""
	local dtb_was_explicit=0
	local dtb_report_was_explicit=0
	local dtc="${DTC:-}"
	local validate_only=0
	local native_modules=0
	local zero_boot_modules=0
	local enforcing="${OPLUS_FEATURE_SELINUX_ENFORCING:-yes}"
	local extra_pack_args=()
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--stock-boot|--base-boot|--donor-boot|--kernel-image|--module-root|--module-manifest|--out|--stock-dir|--migration-dir|--dtb|--dtb-report|--enforcing|--dtc)
			if [[ $# -lt 2 ]]; then
				echo "error: $1 requires a value" >&2
				return 2
			fi
			case "$1" in
			--stock-boot) stock_boot="$2" ;;
			--base-boot) base_boot="$2" ;;
			--donor-boot) donor_boot="$2" ;;
			--kernel-image) kernel_image="$2" ;;
			--module-root) module_root="$2" ;;
			--module-manifest) module_manifest="$2" ;;
			--out) out_img="$2" ;;
			--stock-dir) stock_dir="$2" ;;
			--migration-dir) migration_dir="$2" ;;
			--dtb) dtb_override="$2"; dtb_was_explicit=1 ;;
			--dtb-report) dtb_report_override="$2"; dtb_report_was_explicit=1 ;;
			--enforcing) enforcing="$2" ;;
			--dtc) dtc="$2" ;;
			esac
			shift 2
			;;
		--llvm-strip|--bootconfig-profile|--cmdline-extra|--ksuinit|--kernelsu-ko|--vmlinux-symvers|--vendor-modules-dir|--allow-crc-mismatch|--feature|--vendor-dlkm-avb|--stock-ramdisk)
			if [[ $# -lt 2 ]]; then
				echo "error: $1 requires a value" >&2
				return 2
			fi
			extra_pack_args+=("$1" "$2")
			shift 2
			;;
		--strip-debug|--ksu-lkm|--vendor-dlkm-fstab) extra_pack_args+=("$1"); shift ;;
		--native-modules) native_modules=1; extra_pack_args+=("$1"); shift ;;
		--zero-boot-modules) zero_boot_modules=1; extra_pack_args+=("$1"); shift ;;
		--validate-only) validate_only=1; shift ;;
		*) echo "error: unknown pack-boot argument: $1" >&2; return 2 ;;
		esac
	done
	local target
	target="$(require_explicit_target)" || return $?
	if [[ -n "$stock_boot" && -n "$base_boot" ]] || [[ -z "$stock_boot" && -z "$base_boot" ]]; then
		echo "error: exactly one of --stock-boot or --base-boot is required" >&2
		return 2
	fi
	if [[ -n "$kernel_image" && -n "$donor_boot" ]] || [[ -z "$kernel_image" && -z "$donor_boot" ]]; then
		echo "error: exactly one of --kernel-image or --donor-boot is required" >&2
		return 2
	fi
	if [[ "$zero_boot_modules" -eq 1 ]]; then
		if [[ "$native_modules" -eq 1 ]]; then
			echo "error: --zero-boot-modules cannot be combined with --native-modules" >&2
			return 2
		fi
		if [[ -n "$module_root" || -n "$module_manifest" ]]; then
			echo "error: --zero-boot-modules cannot be combined with --module-root or --module-manifest" >&2
			return 2
		fi
	elif [[ -z "$module_root" || -z "$module_manifest" ]]; then
		echo "error: --module-root and --module-manifest are required" >&2
		return 2
	fi
	if [[ "$enforcing" != yes && "$enforcing" != no ]]; then
		echo "error: --enforcing must be yes or no" >&2
		return 2
	fi
	stock_dir="${stock_dir:-$ROOT_DIR/stock/$target}"
	migration_dir="${migration_dir:-$ROOT_DIR/out/$target/dtb}"
	if [[ "$stock_dir" != /* ]]; then stock_dir="$ROOT_DIR/$stock_dir"; fi
	if [[ "$migration_dir" != /* ]]; then migration_dir="$ROOT_DIR/$migration_dir"; fi
	local project_id
	case "$target" in
	findx3) project_id=20061 ;;
	kebab)  project_id=19805 ;;
	*) echo "error: unsupported OPLUS_TARGET: $target" >&2; return 2 ;;
	esac
	local dtb="$dtb_override"
	local dtb_report="$dtb_report_override"
	if [[ "$dtb_was_explicit" -eq 1 && "$dtb_report_was_explicit" -eq 0 ]]; then
		case "$(basename -- "$dtb")" in
		kona-v2.1-*.dtb) dtb_report="$(dirname -- "$dtb")/dtb-report.json" ;;
		kona-5.15-*.dtb) dtb_report="$(dirname -- "$dtb")/migration-report.json" ;;
		*)
			echo "error: --dtb requires an explicit --dtb-report for this filename" >&2
			return 2
			;;
		esac
		if [[ ! -f "$dtb_report" ]]; then
			echo "error: inferred DTB report is missing: $dtb_report" >&2
			return 2
		fi
	elif [[ "$dtb_was_explicit" -eq 0 && "$dtb_report_was_explicit" -eq 1 ]]; then
		echo "error: --dtb-report requires an explicit --dtb to keep DTB/report pairing unambiguous" >&2
		return 2
	elif [[ "$dtb_was_explicit" -eq 0 && "$dtb_report_was_explicit" -eq 0 ]]; then
		local native_dtb="$migration_dir/kona-v2.1-$project_id.dtb"
		local native_report="$migration_dir/dtb-report.json"
		local legacy_dtb="$migration_dir/kona-5.15-$target.dtb"
		local legacy_report="$migration_dir/migration-report.json"
		local native_pair=0
		local legacy_pair=0
		[[ -f "$native_dtb" && -f "$native_report" ]] && native_pair=1
		[[ -f "$legacy_dtb" && -f "$legacy_report" ]] && legacy_pair=1
		if [[ "$native_pair" -eq 1 && "$legacy_pair" -eq 1 ]]; then
			echo "error: both native and legacy DTB/report pairs exist under $migration_dir; pass --dtb and --dtb-report explicitly" >&2
			return 2
		elif [[ "$native_pair" -eq 1 ]]; then
			dtb="$native_dtb"
			dtb_report="$native_report"
		elif [[ "$legacy_pair" -eq 1 ]]; then
			dtb="$legacy_dtb"
			dtb_report="$legacy_report"
		else
			echo "error: no complete DTB/report pair found under $migration_dir" >&2
			return 2
		fi
	fi
	local pack_args=(
		"$ROOT_DIR/tools/sm8250/pack_boot.py"
		--board "$target"
		--stock-summary "$stock_dir/stock-summary.json"
		--dtb-report "$dtb_report"
		--dtb "$dtb"
		--enforcing "$enforcing"
	)
	if [[ -n "$stock_boot" ]]; then
		pack_args+=(--stock-boot "$stock_boot")
	else
		pack_args+=(--base-boot "$base_boot")
	fi
	if [[ "$zero_boot_modules" -eq 0 ]]; then
		pack_args+=(--module-root "$module_root" --module-manifest "$module_manifest")
	fi
	if [[ -n "$kernel_image" ]]; then
		pack_args+=(--kernel-image "$kernel_image")
	else
		pack_args+=(--donor-boot "$donor_boot")
	fi
	if [[ "$validate_only" -eq 1 ]]; then
		if [[ -n "$out_img" ]]; then
			echo "error: --out cannot be combined with --validate-only" >&2
			return 2
		fi
		pack_args+=(--validate-only)
	else
		out_img="${out_img:-$ROOT_DIR/out/$target/boot-$target-v1.img}"
		pack_args+=(--out "$out_img" --report "${out_img%.img}.validation.json")
	fi
	if [[ -z "$dtc" && -x "${KDIR:-$ROOT_DIR/out/core}/scripts/dtc/dtc" ]]; then
		dtc="${KDIR:-$ROOT_DIR/out/core}/scripts/dtc/dtc"
	fi
	if [[ -n "$dtc" ]]; then pack_args+=(--dtc "$dtc"); fi
	if [[ "$native_modules" -eq 1 && -n "${OPLUS_FEATURE_HYBRIDSWAP:-}" ]]; then
		pack_args+=(--feature "hybridswap=${OPLUS_FEATURE_HYBRIDSWAP}")
	fi
	if [[ "${#extra_pack_args[@]}" -gt 0 ]]; then pack_args+=("${extra_pack_args[@]}"); fi
	python3 -B "${pack_args[@]}"
}

cmd_pack_ak3() {
	python3 -B "$ROOT_DIR/tools/sm8250/pack_anykernel3.py" "$@"
}

cmd="${1:-help}"
shift || true

case "$cmd" in
info)          cmd_info "$@" ;;
core)          cmd_core "$@" ;;
modules)       cmd_modules "$@" ;;
qcom-modules)  cmd_qcom_modules "$@" ;;
stage-boot-modules)
	target="$(require_explicit_target)" || exit $?
	extra_feature_args=()
	if [[ -n "${OPLUS_FEATURE_HYBRIDSWAP:-}" ]]; then
		extra_feature_args+=(--feature "hybridswap=${OPLUS_FEATURE_HYBRIDSWAP}")
	fi
	python3 -B "$ROOT_DIR/tools/sm8250/native_modules.py" stage "${extra_feature_args[@]}" "$@" --target "$target"
	;;
dtb)           cmd_dtb "$@" ;;
extract-stock) cmd_extract_stock "$@" ;;
dt-migrate)    cmd_dt_migrate "$@" ;;
pack-boot)     cmd_pack_boot "$@" ;;
pack-ak3)      cmd_pack_ak3 "$@" ;;
help|-h|--help) usage ;;
*)
	echo "Unknown command: $cmd" >&2
	usage >&2
	exit 2
	;;
esac
