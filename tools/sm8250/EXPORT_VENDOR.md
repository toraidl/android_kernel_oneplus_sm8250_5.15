# Offline SM8250 vendor input export

`export_vendor.py` creates a local, read-back-verified vendor module and ROM
consumption work package for one explicitly selected target. It does not build
an image, create a flashable archive, or access a device.

## Pinned source profiles

Set `OPLUS_TARGET` to exactly `findx3` or `kebab` for both `export` and
`verify`. The bundled `vendor_archive_profiles.json` binds each target to the
SHA-256 of its own complete vendor image and to an ordered file and metadata
inventory. Image paths and basenames are not used to choose a target.

| Target | Archive ID | Required image SHA-256 | Modules |
| --- | --- | --- | ---: |
| `findx3` | `findx3-r5` | `8898ff50458508c24167045d19745c06817c2c04c6dfb4aec552f2445406302d` | 38 |
| `kebab` | `kebab-v61-v3` | `fd50923c5111f0f5a9e76f7945ca7e2ee859a1c028d03d78e59ce5dca8d31b9f` | 41 |

The `findx3` profile uses the r5 vendor image. The `kebab` profile uses the
v61+v3 vendor image. A file from the other target or a different image revision
fails the pinned image or ordered file hash checks; kebab never falls back to
Find X3 inputs.

## Export

Use an absolute path to the local image, local `extract.erofs` ELF executable,
and a new output path whose parent already exists. Keep the output outside this
kernel source repository. For example:

```sh
OPLUS_TARGET=findx3 python3 -B tools/sm8250/export_vendor.py export \
  --image /absolute/path/to/vendor-findx3.img \
  --extractor /absolute/path/to/extract.erofs \
  --output /absolute/path/to/new-findx3-vendor-work-package

OPLUS_TARGET=kebab python3 -B tools/sm8250/export_vendor.py export \
  --image /absolute/path/to/vendor-kebab.img \
  --extractor /absolute/path/to/extract.erofs \
  --output /absolute/path/to/new-kebab-vendor-work-package
```

The tool extracts complete `fs_config` and `file_contexts` sidecars once with
`--only-cfg`. It extracts each selected image subtree into a separate fresh
directory because `extract.erofs -X` replaces the `config/` sidecars. The
subtree logs and the full metadata extraction log are retained beside the
package in `<output>.logs/`.

Export fails if the output or its log directory already exists. It stages the
work package beside the destination, verifies it, and publishes it with an
atomic no-replace rename. A failed run leaves its logs for diagnosis and does
not publish a partial destination.

## Package contents and metadata

The package contains the target's pinned `lib/modules/5.15` files, including
`modules.load`, `modules.dep`, and other `modules.*` controls, plus the pinned
target configuration inputs. The two WCNSS files remain separate, full paths:

* `etc/wifi/qca6390/WCNSS_qcom_cfg.ini`
* `firmware/wlan/qca_cld/qca_cld3_wlan/WCNSS_qcom_cfg.ini`

It also carries the target-specific init rc, the same-image `init.qcom.rc`
under `source-evidence/`, and `bin/vendor_modprobe.sh`. Stock
`etc/data/netmgr_config.xml` is left untouched because `qrtr_mhi` clears SDX55M
WDA TLV `0x1d` (`coalescing_info`) by default.
The source `init.qcom.rc` is checked to import the selected target init rc once.
The init service's module directory, module names, `modules.load`, and
`modules.dep` are cross-checked; the exporter preserves their archived ordering
and does not rewrite it.

The checked archive inputs include these exact paths and hashes:

| Path | SHA-256 (both targets) |
| --- | --- |
| `etc/wifi/qca6390/WCNSS_qcom_cfg.ini` | `04877f4ba2e6fac41db7f9b8662644bbb28da69134c29d8228a3b5f7d053b7c3` |
| `firmware/wlan/qca_cld/qca_cld3_wlan/WCNSS_qcom_cfg.ini` | `202fbf629865b74082f0b165c8fc6693df0765dc785b9c5e18f57e098f47268c` |
| `bin/vendor_modprobe.sh` | `ee74fd6b2a210576c5a30c49637a8921ad4b264fec637d447d13e70db4989981` |

The target init files are distinct and their same-image import lines are
checked:

| Target | Init rc | SHA-256 | Import line in source `init.qcom.rc` |
| --- | --- | --- | --- |
| `findx3` | `etc/init/hw/init.fx3-5.15.rc` | `0d4e10961c63de046ebed197a5c33fced1480bce81a80066674a5cf19dc24768` | `import /vendor/etc/init/hw/init.fx3-5.15.rc` |
| `kebab` | `etc/init/hw/init.sm8250-5.15.rc` | `499d85e068da135c58483659f5dacdc7f3a5bcf4630754230afdb31c8385d0be` | `import /vendor/etc/init/hw/init.sm8250-5.15.rc` |

Full fs_config and file_contexts sidecars verify the key policy rows as
follows: both WCNSS files are `0:0 0644`; the init rc is
`0:0 0644` with `vendor_configs_file`; the Wi-Fi config uses
`vendor_configs_file`, and its firmware copy uses `vendor_firmware_file`.
`vendor_modprobe.sh` is `0:2000 0750` with `vendor_modinstall-sh_exec`.
Module files and `modules.*` controls are `0:0 0644` with `vendor_file`.
These are vendor filesystem metadata values from the extracted sidecars, not
permissions or labels applied to the host output.

Both archived `modules.load` files have 25 entries and SHA-256
`a3188246b49c5ef6ddbed74145d5d9679e7b2080d1f3238abfe50592b70e7f5e`.
`modules.dep` has 38 Find X3 entries and 41 kebab entries, with target-specific
hashes pinned in the profile. Dependency paths, loaded modules, and both
targets' init service ordering pass the offline structural checks. The 25
`modules.load` names also occur in the target init services. The package records
this overlap; offline checks do not establish combined runtime scheduling or
duplicate-load behavior.

`rom/module_manifest.json` is generated with the shared
`tools/sm8250/module_manifest.py` API and checked against the target profile.
`rom/vendor_fs_config.fragment` records vendor uid, gid, and mode from the full
fs_config sidecar. `rom/vendor_file_contexts.fragment` records the matching
SELinux rules. Extracted host modes are recorded separately as observations;
they are not treated as vendor filesystem modes and no SELinux labels are set
on the host output.

`rom/rom-consumption.json` identifies the target, archive SHA-256, all
artifacts and their hashes, full-path config metadata, init import, loader
release gate, module load/dependency information, and known blockers. The
exporter's `VERIFIED` status means these offline archive and package checks
passed. `rom_acceptance` remains `NOT_RUN` and `release_ready` remains false.

## Independent read-back verification

Export prints the SHA-256 of `rom/rom-consumption.json` and writes the same
value to `<output>.logs/rom-consumption.sha256`. Preserve that value outside
the package. Verification requires it explicitly, so edits to package metadata
are rejected even if the package's internal hashes are also edited:

```sh
OPLUS_TARGET=findx3 python3 -B tools/sm8250/export_vendor.py verify \
  --package /absolute/path/to/new-findx3-vendor-work-package \
  --expected-consumption-sha256 <sha256-from-export-output>

OPLUS_TARGET=kebab python3 -B tools/sm8250/export_vendor.py verify \
  --package /absolute/path/to/new-kebab-vendor-work-package \
  --expected-consumption-sha256 <sha256-from-export-output>
```

Verification independently locks the explicit target, vendor partition,
archive ID and image SHA to the static profile. It checks the module manifest,
each ordered artifact and hash, file metadata, the complete package file set,
the WCNSS paths, target init import, loader gate, and the out-of-band
consumption metadata SHA. Missing, extra, cross-target, changed, or unsafe
files fail verification.

## Unresolved findings and acceptance boundary

The archived q6/MHI CRC mismatch recorded in
`../../../kernel_build/docs/sm8250-migration/03b-archive-crcs.md` remains
`UNRESOLVED` in every package. The exporter does not modify CRCs or waive
module version checks. The archived `vendor_modprobe.sh` also gates on its
exact recorded `/proc/version` release string; the package records that string
and reports the comparison as unverified unless `--expected-kernel-release`
is supplied. Even a matching string does not establish ABI compatibility or
runtime behavior.

This is a local offline input work package. It is not a `vendor.img`, ROM,
release package, boot candidate, or device acceptance result. The exporter
does not pack, flash, push, boot, or test a device.
