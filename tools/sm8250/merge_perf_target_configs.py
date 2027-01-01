#!/usr/bin/env python3
"""Merge stock 4.19 targetresourceconfigs.xml with kernel-scoped 5.15 and 6.18 configs.

libqti-perfd.so (PerfDataStore::TargetResourcesCB) natively prefix-matches the
Kernel="<major>.<minor>" attribute on each <Config> element against
/proc/sys/kernel/osrelease. Tagging untagged stock 4.19 entries with
Kernel="4.19" and appending Kernel="5.15" and Kernel="6.18" blocks yields a
single unified /vendor/etc/perf/targetresourceconfigs.xml requiring zero init
hooks, zero bind-mounts, and zero SELinux policy edits.
"""

from __future__ import annotations

import argparse
import pathlib
import xml.etree.ElementTree as ET


def merge_target_resource_configs(
    base_xml_text: str,
    overlay_paths: list[pathlib.Path],
    base_kernel: str = "4.19",
) -> str:
    root = ET.fromstring(base_xml_text)
    if root.tag != "ResourceConfigs":
        raise ValueError(f"unexpected root tag: {root.tag!r}")
    perf_res = root.find("PerfResources")
    if perf_res is None:
        raise ValueError("missing <PerfResources> in base XML")

    # Collect overlay kernel tags so re-running merge is idempotent.
    overlay_blocks: list[tuple[str, list[ET.Element]]] = []
    overlay_kernels: set[str] = set()
    for path in overlay_paths:
        o_root = ET.parse(path).getroot()
        o_perf = o_root.find("PerfResources")
        if o_perf is None:
            raise ValueError(f"missing <PerfResources> in {path}")
        elems = [child for child in o_perf if child.tag == "Config"]
        if not elems:
            raise ValueError(f"no <Config> entries in {path}")
        kernels = {e.attrib.get("Kernel", "") for e in elems}
        if len(kernels) != 1 or "" in kernels:
            raise ValueError(f"{path}: expected single non-empty Kernel attribute, got {kernels}")
        kver = next(iter(kernels))
        overlay_kernels.add(kver)
        overlay_blocks.append((kver, elems))

    # Strip any prior merged overlay entries (idempotency) and tag untagged base entries.
    kept_base: list[ET.Element] = []
    for child in list(perf_res):
        if child.tag != "Config":
            continue
        kver = child.attrib.get("Kernel", "")
        if kver in overlay_kernels:
            continue
        if not kver:
            child.attrib["Kernel"] = base_kernel
        kept_base.append(child)

    perf_res.clear()
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        "<!-- Unified SM8250 multi-kernel (4.19 / 5.15 / 6.18) Perf HAL targetresourceconfigs.xml -->",
        "<ResourceConfigs>",
        "    <PerfResources>",
        f"        <!-- Kernel {base_kernel} (stock baseline) -->",
    ]
    for elem in kept_base:
        lines.append("        " + ET.tostring(elem, encoding="unicode").strip())
    for kver, elems in overlay_blocks:
        lines.append(f"        <!-- Kernel {kver} -->")
        for elem in elems:
            lines.append("        " + ET.tostring(elem, encoding="unicode").strip())
    lines.extend([
        "    </PerfResources>",
        "</ResourceConfigs>",
        "",
    ])
    merged = "\n".join(lines)
    # Round-trip parse sanity check.
    ET.fromstring(merged)
    return merged


def merge_perf_boost_configs(
    base_xml_text: str,
    overlay_paths: list[pathlib.Path],
    base_kernel: str = "4.19",
) -> str:
    root = ET.fromstring(base_xml_text)
    if root.tag != "BoostConfigs":
        raise ValueError(f"unexpected root tag: {root.tag!r}")
    perf_boost = root.find("PerfBoost")
    if perf_boost is None:
        raise ValueError("missing <PerfBoost> in base XML")

    overlay_blocks: list[tuple[str, list[ET.Element]]] = []
    overlay_kernels: set[str] = set()
    for path in overlay_paths:
        o_root = ET.parse(path).getroot()
        o_boost = o_root.find("PerfBoost")
        if o_boost is None:
            raise ValueError(f"missing <PerfBoost> in {path}")
        elems = [child for child in o_boost if child.tag == "Config"]
        if not elems:
            raise ValueError(f"no <Config> entries in {path}")
        kernels = {e.attrib.get("Kernel", "") for e in elems}
        if len(kernels) != 1 or "" in kernels:
            raise ValueError(f"{path}: expected single non-empty Kernel attribute, got {kernels}")
        kver = next(iter(kernels))
        overlay_kernels.add(kver)
        overlay_blocks.append((kver, elems))

    kept_base: list[ET.Element] = []
    for child in list(perf_boost):
        if child.tag != "Config":
            continue
        kver = child.attrib.get("Kernel", "")
        if kver in overlay_kernels:
            continue
        if not kver:
            child.attrib["Kernel"] = base_kernel
        kept_base.append(child)

    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        "<!-- Unified SM8250 multi-kernel (4.19 / 5.15 / 6.18) Perf HAL perfboostsconfig.xml -->",
        "<BoostConfigs>",
        "    <PerfBoost>",
        f"        <!-- Kernel {base_kernel} (stock baseline) -->",
    ]
    for elem in kept_base:
        lines.append("        " + ET.tostring(elem, encoding="unicode").strip())
    for kver, elems in overlay_blocks:
        lines.append(f"        <!-- Kernel {kver} -->")
        for elem in elems:
            lines.append("        " + ET.tostring(elem, encoding="unicode").strip())
    lines.extend([
        "    </PerfBoost>",
        "</BoostConfigs>",
        "",
    ])
    merged = "\n".join(lines)
    ET.fromstring(merged)
    return merged


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("base", type=pathlib.Path, help="Stock 4.19 Perf HAL XML")
    ap.add_argument("overlays", nargs="+", type=pathlib.Path, help="Kernel-scoped XML overlays (e.g. 5.15, 6.18)")
    ap.add_argument("-o", "--output", type=pathlib.Path, required=True, help="Output merged XML path")
    ap.add_argument("--base-kernel", default="4.19", help="Kernel attribute for untagged base entries (default: 4.19)")
    ap.add_argument("--kind", choices=("target", "boost"), default="target", help="XML schema kind (default: target)")
    args = ap.parse_args()

    merger = merge_target_resource_configs if args.kind == "target" else merge_perf_boost_configs
    merged = merger(
        args.base.read_text(encoding="utf-8"),
        args.overlays,
        base_kernel=args.base_kernel,
    )
    args.output.write_text(merged, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
