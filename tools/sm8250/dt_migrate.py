#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic 4.19 -> 5.15 SM8250 (Kona) Device Tree migrator.

Modifies a stock 4.19 base DTB in-place while preserving 100% of __symbols__
so the device's untouched stock DTBO overlays cleanly via ABL or fdtoverlay.
"""

import argparse
from collections import OrderedDict
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
GCC_MAP_PATH = SCRIPT_DIR / "gcc_kona_to_sm8250.json"
sys.path.insert(0, str(SCRIPT_DIR))
from target_identity import (  # noqa: E402
    parse_dts_metadata,
    profile_for,
    require_dts_identity,
    validate_environment,
    validate_stock_summary,
)


class DTNode:
    def __init__(self, name: str):
        self.name = name
        self.props: OrderedDict[str, str | None] = OrderedDict()
        self.children: OrderedDict[str, DTNode] = OrderedDict()

    def get(self, path: str) -> "DTNode | None":
        if path in ("", "/"):
            return self
        cur = self
        for part in path.strip("/").split("/"):
            if part not in cur.children:
                return None
            cur = cur.children[part]
        return cur

    def ensure(self, path: str) -> "DTNode":
        cur = self
        for part in path.strip("/").split("/"):
            if part not in cur.children:
                cur.children[part] = DTNode(part)
            cur = cur.children[part]
        return cur

    def walk(self, prefix: str = ""):
        full = prefix if prefix else "/"
        yield full, self
        for name, child in self.children.items():
            cpath = f"{prefix}/{name}" if prefix else f"/{name}"
            yield from child.walk(cpath)


def parse_dts(text: str) -> DTNode:
    root: DTNode | None = None
    stack: list[DTNode] = []
    buf = ""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("/dts-v1/") or line.startswith("/plugin/") or line.startswith("/memreserve/"):
            continue
        if buf:
            line = buf + " " + line
            buf = ""

        if line.endswith("{"):
            name = line[:-1].strip()
            node = DTNode(name)
            if not stack:
                root = node
            else:
                stack[-1].children[name] = node
            stack.append(node)
        elif line == "};":
            if stack:
                stack.pop()
        elif line.endswith(";"):
            stmt = line[:-1].strip()
            if "=" in stmt:
                k, v = stmt.split("=", 1)
                stack[-1].props[k.strip()] = v.strip()
            else:
                stack[-1].props[stmt] = None
        else:
            # Multi-line property value
            buf = line

    if root is None:
        raise ValueError("Failed to parse DTS root node")
    return root


def serialize_dts(root: DTNode) -> str:
    lines = ["/dts-v1/;", ""]

    def emit(node: DTNode, indent: int):
        pad = "\t" * indent
        lines.append(f"{pad}{node.name} {{")
        for k, v in node.props.items():
            if v is None:
                lines.append(f"{pad}\t{k};")
            else:
                lines.append(f"{pad}\t{k} = {v};")
        for child in node.children.values():
            lines.append("")
            emit(child, indent + 1)
        lines.append(f"{pad}}};")

    emit(root, 0)
    lines.append("")
    return "\n".join(lines)


def collect_phandles(root: DTNode) -> set[int]:
    used: set[int] = set()
    for _, node in root.walk():
        for k in ("phandle", "linux,phandle"):
            v = node.props.get(k)
            if v:
                m = re.search(r"0x[0-9a-fA-F]+|\d+", v)
                if m:
                    used.add(int(m.group(0), 0))
    return used


def parse_u32_cells(val: str) -> list[int] | None:
    val = val.strip()
    if not (val.startswith("<") and val.endswith(">")):
        return None
    inner = val[1:-1].strip()
    if not inner:
        return []
    return [int(tok, 0) for tok in inner.split()]


def fmt_u32_cells(cells: list[int]) -> str:
    return "<" + " ".join(f"0x{c:x}" if c >= 10 else f"0x{c:02x}" for c in cells) + ">"


class PhandleAllocator:
    def __init__(self, used: set[int]):
        self.next_id = max(used, default=0x100) + 1
        self.allocated: dict[str, int] = {}

    def alloc(self, label: str) -> int:
        val = self.next_id
        self.next_id += 1
        self.allocated[label] = val
        return val


def migrate_tree(root: DTNode, alloc: PhandleAllocator, gcc_map: dict[int, int]) -> dict:
    report = {
        "gcc_phandle": None,
        "gcc_clocks_remapped": 0,
        "i2c_dma_stripped": [],
        "qup_compat_fixed": [],
        "bt_fifo_injected": [],
        "pas_migrated": [],
        "glink_injected": [],
        "pcie_fixed": [],
        "pcie_bw_scale_migrated": [],
        "cnss_icc_migrated": [],
        "allocated_phandles": {},
    }

    # --- R00: Migrate /soc/rsc@18200000 (apps_rsc) to 5.15 drv@2 layout ---
    # Must run BEFORE R01 so gcc/dispcc/gpucc can resolve rpmhcc phandle.
    syms = root.get("/__symbols__")
    apps_rsc = root.get("/soc/rsc@18200000")
    rpmhcc_ph = None
    if apps_rsc:
        apps_rsc.props["qcom,drv-count"] = "<0x03>"
        drv2 = apps_rsc.children.get("drv@2")
        if drv2 is None:
            drv2 = DTNode("drv@2")
            apps_rsc.children["drv@2"] = drv2
        drv2.props["qcom,drv-id"] = "<0x02>"
        drv2.props["qcom,tcs-offset"] = "<0xd00>"

        # 5.15 rpmh-rsc only reads TCS layout from drv@N/channel@*
        # children (10 cells = 5 (type,count) pairs); without it
        # num_channels stays 0 and every ACTIVE_ONLY vote fails.
        chan2 = drv2.children.get("channel@0")
        if chan2 is None:
            chan2 = DTNode("channel@0")
            drv2.children["channel@0"] = chan2
        chan2.props["qcom,tcs-config"] = (
            "<0x02 0x02 0x00 0x03 0x01 0x03 0x03 0x00 0x04 0x00>")

        # Move qcom,rpmhclk -> drv@2/clock-controller
        old_clk = apps_rsc.children.pop("qcom,rpmhclk", None)
        if old_clk is not None:
            old_clk.name = "clock-controller"
            old_clk.props["compatible"] = '"qcom,sm8250-rpmh-clk"'
            drv2.children["clock-controller"] = old_clk
        rpmhcc = drv2.children.get("clock-controller")
        if rpmhcc:
            rpmhcc.props["compatible"] = '"qcom,sm8250-rpmh-clk"'
            if "phandle" in rpmhcc.props:
                rpmhcc_ph = parse_u32_cells(rpmhcc.props["phandle"])[0]
            else:
                rpmhcc_ph = alloc.alloc("rpmhcc")
                rpmhcc.props["phandle"] = f"<0x{rpmhcc_ph:x}>"

        # Move all rpmh-regulator-* children into drv@2/
        for cname in list(apps_rsc.children.keys()):
            if cname.startswith("rpmh-regulator-"):
                drv2.children[cname] = apps_rsc.children.pop(cname)

        # Keep __symbols__ consistent for any DTBO references into apps_rsc
        if syms:
            for sk, sv in list(syms.props.items()):
                if not sv:
                    continue
                if sv == '"/soc/rsc@18200000/qcom,rpmhclk"':
                    syms.props[sk] = '"/soc/rsc@18200000/drv@2/clock-controller"'
                elif sv.startswith('"/soc/rsc@18200000/rpmh-regulator-'):
                    syms.props[sk] = sv.replace(
                        '"/soc/rsc@18200000/rpmh-regulator-',
                        '"/soc/rsc@18200000/drv@2/rpmh-regulator-',
                        1,
                    )

    # --- R01: GCC controller + usb3 pipe clock + full-tree clock ID remapping ---
    gcc = root.get("/soc/qcom,gcc@100000")
    if gcc is None:
        raise RuntimeError("Missing /soc/qcom,gcc@100000 in base DTB")

    gcc_phandle_cells = parse_u32_cells(gcc.props.get("phandle", ""))
    if not gcc_phandle_cells:
        raise RuntimeError("Missing phandle on /soc/qcom,gcc@100000")
    gcc_phandle = gcc_phandle_cells[0]
    report["gcc_phandle"] = hex(gcc_phandle)

    gcc.props["compatible"] = '"qcom,gcc-sm8250\\0syscon"'

    # Inject fixed usb3 pipe clock referenced by 5.15 gcc-sm8250 if absent
    clocks_node = root.ensure("/soc/clocks")
    pipe_clk = clocks_node.children.get("usb3-phy-wrapper-gcc-usb30-pipe-clk")
    if pipe_clk is None:
        pipe_ph = alloc.alloc("usb3_pipe_clk")
        pipe_clk = DTNode("usb3-phy-wrapper-gcc-usb30-pipe-clk")
        pipe_clk.props["compatible"] = '"fixed-clock"'
        pipe_clk.props["#clock-cells"] = "<0x00>"
        pipe_clk.props["clock-frequency"] = "<0x7735940>"
        pipe_clk.props["clock-output-names"] = '"usb3_phy_wrapper_gcc_usb30_pipe_clk"'
        pipe_clk.props["phandle"] = f"<0x{pipe_ph:x}>"
        clocks_node.children["usb3-phy-wrapper-gcc-usb30-pipe-clk"] = pipe_clk
    else:
        pipe_clk.props.setdefault("clock-output-names", '"usb3_phy_wrapper_gcc_usb30_pipe_clk"')
        pipe_ph = parse_u32_cells(pipe_clk.props["phandle"])[0]

    sleep_clk = root.get("/soc/clocks/sleep-clk")
    sleep_ph = None
    if sleep_clk:
        if "phandle" in sleep_clk.props:
            sleep_ph = parse_u32_cells(sleep_clk.props["phandle"])[0]
        else:
            sleep_ph = alloc.alloc("sleep_clk")
            sleep_clk.props["phandle"] = f"<0x{sleep_ph:x}>"

    if rpmhcc_ph is not None and sleep_ph is not None:
        gcc.props["clocks"] = fmt_u32_cells([rpmhcc_ph, 0, rpmhcc_ph, 1, sleep_ph, 0, pipe_ph])
        gcc.props["clock-names"] = r'"bi_tcxo\0bi_tcxo_ao\0sleep_clk\0usb3_phy_wrapper_gcc_usb30_pipe_clk"'

    # Build phandle -> #clock-cells map so 'clocks' properties advance by exact
    # clock-specifier stride and never misinterpret a clock ID cell as a phandle.
    clock_cells_by_phandle: dict[int, int] = {}
    for _p, _n in root.walk():
        ph_str = _n.props.get("phandle")
        cc_str = _n.props.get("#clock-cells")
        if ph_str and cc_str:
            ph_cells = parse_u32_cells(ph_str)
            cc_cells = parse_u32_cells(cc_str)
            if ph_cells and cc_cells:
                clock_cells_by_phandle[ph_cells[0]] = cc_cells[0]

    # Remap every <&gcc old_id> pair in 'clocks' properties across the whole tree
    for path, node in root.walk():
        if path == "/soc/qcom,gcc@100000":
            continue
        if "clocks" not in node.props or node.props["clocks"] is None:
            continue
        cells = parse_u32_cells(node.props["clocks"])
        if not cells:
            continue
        changed = False
        i = 0
        while i < len(cells):
            provider_ph = cells[i]
            n_cells = clock_cells_by_phandle.get(provider_ph, 1)
            if (
                provider_ph == gcc_phandle
                and n_cells == 1
                and i + 1 < len(cells)
                and cells[i + 1] in gcc_map
            ):
                cells[i + 1] = gcc_map[cells[i + 1]]
                report["gcc_clocks_remapped"] += 1
                changed = True
            i += 1 + n_cells
        if changed:
            node.props["clocks"] = fmt_u32_cells(cells)

    # Ensure dispcc / gpucc parent clocks match 5.15 drivers
    dispcc = root.get("/soc/qcom,dispcc@af00000")
    if dispcc and rpmhcc_ph is not None:
        dispcc.props["compatible"] = r'"qcom,kona-dispcc\0syscon"'
        dispcc.props["clocks"] = fmt_u32_cells([gcc_phandle, 0x17, rpmhcc_ph, 0, rpmhcc_ph, 1])
        dispcc.props["clock-names"] = r'"cfg_ahb_clk\0bi_tcxo\0bi_tcxo_ao"'

    # 5.15 dispcc-sm8250 (mdss_gdsc) and videocc-sm8250 (mvs* gdscs) declare
    # .supply = "mmcx", whereas 4.19 Kona DT only provides vdd_mm-supply.
    # Without mmcx-supply, mdss_gdsc binds to regulator-dummy so real MMCX
    # (pm8150a_s4_level) collapses when videocc sync_state drops vdd_mm.
    for cc_path in ("/soc/qcom,dispcc@af00000", "/soc/qcom,videocc@abf0000"):
        cc_node = root.get(cc_path)
        if cc_node and "vdd_mm-supply" in cc_node.props and "mmcx-supply" not in cc_node.props:
            cc_node.props["mmcx-supply"] = cc_node.props["vdd_mm-supply"]

    gpucc = root.get("/soc/qcom,gpucc@3d90000")
    if gpucc and rpmhcc_ph is not None:
        gpucc.props["compatible"] = r'"qcom,gpucc-kona\0syscon"'
        gpucc.props["clocks"] = fmt_u32_cells([rpmhcc_ph, 0, gcc_phandle, 0x22, gcc_phandle, 0x23])
        gpucc.props["clock-names"] = r'"bi_tcxo\0gcc_gpu_gpll0_clk_src\0gcc_gpu_gpll0_div_clk_src"'

    # --- R02: CPUFreq-HW / EPSS ---
    cpufreq = root.get("/soc/qcom,cpufreq-hw")
    if cpufreq and cpufreq.props.get("compatible") == '"qcom,cpufreq-hw-epss"':
        cpufreq.props["compatible"] = '"qcom,cpufreq-epss"'

    # --- R03 & R04: ADSP / SLPI / CDSP PAS + SLPI/CDSP glink-edge + ADSP APRv2 ---
    ipcc_mproc_val = None
    dsps = root.get("/soc/qcom,glink/dsps")
    if dsps and "mboxes" in dsps.props:
        ipcc_mproc_val = dsps.props["mboxes"]

    slpi_phandle = None
    pas_specs = {
        "adsp": ("qcom,kona-adsp-pas", None),
        "slpi": ("qcom,kona-slpi-pas", ("slpi", "dsps", 3, 2)),
        "cdsp": ("qcom,kona-cdsp-pas", None),
    }
    for path, node in list(root.walk()):
        if node.props.get("compatible") != '"qcom,pil-tz-generic"':
            continue
        fw = (node.props.get("qcom,firmware-name") or "").strip('"')
        if fw not in pas_specs:
            continue
        compat, glink_cfg = pas_specs[fw]
        node.props["compatible"] = f'"{compat}"'
        node.props["interrupt-names"] = r'"wdog\0fatal\0handover\0ready\0stop-ack"'
        if "qcom,smem-state-names" in node.props:
            node.props["qcom,smem-state-names"] = '"stop"'
        for drop in ("mboxes", "mbox-names", "qcom,signal-aop"):
            node.props.pop(drop, None)
        if "reg-names" not in node.props:
            if "vdd_mx-supply" in node.props:
                node.props["reg-names"] = r'"vdd_cx\0vdd_mx"'
            elif "vdd_cx-supply" in node.props:
                node.props["reg-names"] = '"vdd_cx"'
        if "vdd_cx-uV-uA" not in node.props and "qcom,vdd_cx-uV-uA" in node.props:
            node.props["vdd_cx-uV-uA"] = node.props["qcom,vdd_cx-uV-uA"]
        if "vdd_mx-uV-uA" not in node.props and "qcom,vdd_mx-uV-uA" in node.props:
            node.props["vdd_mx-uV-uA"] = node.props["qcom,vdd_mx-uV-uA"]
        if fw == "slpi":
            if "phandle" in node.props:
                slpi_phandle = parse_u32_cells(node.props["phandle"])[0]
            else:
                slpi_phandle = alloc.alloc("slpi_pas")
                node.props["phandle"] = f"<0x{slpi_phandle:x}>"

        if glink_cfg and "glink-edge" not in node.children and ipcc_mproc_val:
            label, glink_label, remote_pid, qrtr_net_id = glink_cfg
            edge = DTNode("glink-edge")
            if fw == "slpi" and dsps is not None:
                # 5.15 qcom_glink_smem requires full IPCC interrupt-parent,
                # transport="smem", mbox-names, fastrpc rpmsg, ssr, and qrtr
                # intents copied from the board's stock /soc/qcom,glink/dsps.
                for k in ("interrupt-parent", "interrupts", "mboxes", "mbox-names",
                          "transport", "label", "qcom,remote-pid", "qcom,glink-label"):
                    if k in dsps.props:
                        edge.props[k] = dsps.props[k]
                edge.props.setdefault("label", f'"{label}"')
                edge.props.setdefault("qcom,remote-pid", f"<0x{remote_pid:x}>")
                edge.props.setdefault("qcom,glink-label", f'"{glink_label}"')
                for cname in ("qcom,msm_fastrpc_rpmsg", "qcom,slpi_glink_ssr", "qcom,slpi_qrtr"):
                    src_c = dsps.children.get(cname)
                    if src_c is None:
                        continue
                    dst_c = DTNode(cname)
                    for ck, cv in src_c.props.items():
                        if cname == "qcom,slpi_glink_ssr" and ck == "qcom,notify-edges":
                            continue
                        dst_c.props[ck] = cv
                    edge.children[cname] = dst_c
            else:
                edge.props["interrupts"] = "<0x00 0x240 0x01>"
                edge.props["mboxes"] = ipcc_mproc_val
                edge.props["label"] = f'"{label}"'
                edge.props["qcom,remote-pid"] = f"<0x{remote_pid:x}>"
                edge.props["qcom,glink-label"] = f'"{glink_label}"'

                qrtr = DTNode(f"qcom,{label}_qrtr")
                qrtr.props["compatible"] = '"qcom,glink-qrtr"'
                qrtr.props["qcom,glink-channels"] = '"IPCRTR"'
                qrtr.props["qcom,net-id"] = f"<0x{qrtr_net_id:x}>"
                edge.children[qrtr.name] = qrtr

            node.children["glink-edge"] = edge
            report["glink_injected"].append(path)

        report["pas_migrated"].append(path)

    ssc_sensors = root.get("/soc/qcom,msm-ssc-sensors")
    if ssc_sensors and slpi_phandle is not None:
        ssc_sensors.props["qcom,rproc-handle"] = f"<0x{slpi_phandle:x}>"

    # 5.15 frpc-adsprpc.ko only registers the msm/slpi/sensor_pd PDR lookup
    # when qcom,fastrpc-slpi-sensors-pdr is present on /soc/qcom,msm_fastrpc.
    fastrpc = root.get("/soc/qcom,msm_fastrpc")
    if fastrpc is not None and slpi_phandle is not None:
        fastrpc.props["qcom,fastrpc-slpi-sensors-pdr"] = None

    adsp_glink = root.get("/soc/qcom,glink/adsp")
    if adsp_glink:
        adsp_glink.props["label"] = '"lpass"'
        apr = adsp_glink.children.get("qcom,apr_tal_rpmsg")
        if apr:
            # R13: 5.15 qcom_apr.ko enumerates APR service devices exclusively
            # from apr-service@* child nodes under qcom,apr_tal_rpmsg. Without
            # them, q6_dlkm fails with "ocm_core_open: Unable to register CORE"
            # (q6core core_no_handle), no ALSA card registers, and Android's
            # SoundTriggerMiddlewareService loops on getProperties_2_3 (-19).
            apr.props["#address-cells"] = "<0x01>"
            apr.props["#size-cells"] = "<0x00>"
            apr.props["compatible"] = '"qcom,apr-v2"'
            apr.props["qcom,apr-domain"] = "<0x04>"
            apr_services = (
                (0x03, "qcom,q6core"),
                (0x04, "qcom,q6afe"),
                (0x07, "qcom,q6asm"),
                (0x08, "qcom,q6adm"),
                (0x09, "qcom,q6mvm"),
                (0x0A, "qcom,q6cvs"),
                (0x0B, "qcom,q6cvp"),
                (0x0C, "qcom,q6usm"),
                (0x0D, "qcom,q6lsm"),
            )
            for reg_id, svc_compat in apr_services:
                sname = f"apr-service@{reg_id:x}"
                svc = apr.children.get(sname) or DTNode(sname)
                svc.props["compatible"] = f'"{svc_compat}"'
                svc.props["reg"] = fmt_u32_cells([reg_id])
                apr.children[sname] = svc

    # --- R05: GENI I2C GPI-DMA stripping + QUP wrapper compat + BT UART FIFO ---
    for path, node in root.walk():
        compat = node.props.get("compatible") or ""
        if '"qcom,i2c-geni"' in compat:
            if "dmas" in node.props or "dma-names" in node.props:
                node.props.pop("dmas", None)
                node.props.pop("dma-names", None)
                report["i2c_dma_stripped"].append(path)
            # 5.15 upstream i2c-qcom-geni defaults to 100 kHz when clock-frequency
            # is absent (4.19 downstream defaulted to 400 kHz). AW8697 RichTap
            # 24 kHz RTP streaming on i2c@a8c000 needs ~24 KB/s (>100 kHz).
            if path == "/soc/i2c@a8c000" and "clock-frequency" not in node.props:
                node.props["clock-frequency"] = "<0x61a80>"
        if '"qcom,qupv3-geni-se"' in compat:
            node.props["compatible"] = '"qcom,geni-se-qup"'
            report["qup_compat_fixed"].append(path)
        if '"qcom,msm-geni-serial-hs"' in compat:
            node.props["qcom,force-fifo-mode"] = None
            report["bt_fifo_injected"].append(path)

    # --- R06: PCIe RC0/RC1/RC2 + CNSS2 QCA6390 ---
    for pcie_path in ("/soc/qcom,pcie@1c00000", "/soc/qcom,pcie@1c10000"):
        pcie = root.get(pcie_path)
        if pcie:
            pcie.props["device_type"] = '"pci"'
            pcie.props["bus-range"] = "<0x00 0x01>"
            if pcie_path == "/soc/qcom,pcie@1c00000":
                pcie.props["qcom,config-recovery"] = None
                if "qcom,drv-supported" in pcie.props or "qcom,drv-name" in pcie.props:
                    pcie.props["qcom,drv-name"] = '"lpass"'
                    pcie.props.setdefault("qcom,drv-l1ss-timeout-us", "<0x2710>")
                    pcie.props["qcom,l1ss-sleep-disable"] = "<0x01>"
                    pcie.props["qcom,gdsc-clk-drv-ss-nonvotable"] = None
                    # 5.15 pci_msm_drv legacy_contract defaults suppressible to
                    # [1,0,0,0,1,1,0,0,0,0,0], which inverts stock 4.19 SM8250 RC0
                    # (where ldo/tbu/phy_refgen/ddrss_sf_tbu are suppressible=1 and
                    # pipe/mstr_axi/slv_axi are unsuppressible=0).
                    pcie.props["clock-suppressible"] = (
                        "<0x00 0x00 0x00 0x00 0x00 0x00 0x01 0x00 0x01 0x01 0x01>"
                    )
            report["pcie_fixed"].append(pcie_path)

    # 5.15 pci_msm_drv expects 3-cell qcom,bw-scale entries
    # {cx_vreg_min, mx_vreg_min, rate_change_freq} whereas stock 4.19 DTs use
    # 2-cell {cx_vreg_min, rate_change_freq} (6 cells for Gen1..3). Without
    # inserting mx_vreg_min = 0x00 (SM8250 has no vreg-mx-supply), DRV resume
    # reads 0x124f800 (19.2 MHz) as cx_vreg_min > max_v (0xffff) -> BUG_ON.
    for pcie_path in (
        "/soc/qcom,pcie@1c00000",
        "/soc/qcom,pcie@1c08000",
        "/soc/qcom,pcie@1c10000",
    ):
        pcie = root.get(pcie_path)
        if pcie and "qcom,bw-scale" in pcie.props:
            bw_cells = parse_u32_cells(pcie.props["qcom,bw-scale"] or "")
            if bw_cells is not None and len(bw_cells) == 6:
                migrated_bw: list[int] = []
                for idx in range(0, 6, 2):
                    migrated_bw.extend([bw_cells[idx], 0x00, bw_cells[idx + 1]])
                pcie.props["qcom,bw-scale"] = fmt_u32_cells(migrated_bw)
                report["pcie_bw_scale_migrated"].append(pcie_path)

    cnss = root.get("/soc/qcom,cnss-qca6390@b0000000")
    if cnss:
        # 5.15 cnss2 treats qcom,converged-dt as CNSS_DTT_CONVERGED and aborts
        # cnss_probe() with -EINVAL in cnss_get_dev_cfg_node() when no QCA6490
        # wlan_sw_ctrl/chip_cfg child exists. Strip it for QCA6390 boards.
        cnss.props.pop("qcom,converged-dt", None)
        cnss.props.pop("qcom,cmd_db_name", None)
        cnss.props["cnss-enable-self-recovery"] = None
        cnss.props["qcom,wlan"] = None
        cnss.props["qcom,same-dt-multi-dev"] = None

    # --- R07: 5.15 Kona Interconnect (qnoc-kona) topology + bcm_voter ---
    bcm_voter = root.ensure("/soc/rsc@18200000/drv@2/bcm_voter")
    bcm_voter.props["compatible"] = '"qcom,bcm-voter"'
    if "phandle" in bcm_voter.props:
        bcm_ph = parse_u32_cells(bcm_voter.props["phandle"])[0]
    else:
        bcm_ph = alloc.alloc("bcm_voter")
        bcm_voter.props["phandle"] = f"<0x{bcm_ph:x}>"

    soc = root.ensure("/soc")
    noc_specs = [
        ("interconnect@1500000", "config_noc", '"qcom,kona-config_noc"', "<0x1500000 0x28000>", False, None),
        ("interconnect@16e0000", "aggre1_noc", '"qcom,kona-aggre1_noc"', "<0x16e0000 0x1f180>", False, [gcc_phandle, 6, gcc_phandle, 7, gcc_phandle, 8]),
        # Hosts xm_pcie3_0 (MASTER_PCIE_0), the only start node of the
        # QCA6390 PCIe0 -> DDR path in qnoc-kona.
        ("interconnect@1700000", "aggre2_noc", '"qcom,kona-aggre2_noc"', "<0x1700000 0x3d180>", False, None),
        ("interconnect@1620000", "system_noc", '"qcom,kona-system_noc"', "<0x1620000 0x1c200>", False, None),
        ("interconnect@9100000", "gem_noc", '"qcom,kona-gem_noc"', "<0x9100000 0xae200>", True, None),
        ("interconnect@2", "mc_virt", '"qcom,kona-mc_virt"', None, True, None),
        ("interconnect@1740000", "mmss_noc", '"qcom,kona-mmss_noc"', "<0x1740000 0x1f080>", True, None),
    ]
    noc_ph: dict[str, int] = {}
    for node_name, key, compat, reg, dual_voter, clks in noc_specs:
        n = soc.children.get(node_name)
        if n is None:
            n = DTNode(node_name)
            soc.children[node_name] = n
        n.props["compatible"] = compat
        n.props["#interconnect-cells"] = "<0x01>"
        n.props["qcom,skip-qos"] = None
        if reg:
            n.props["reg"] = reg
        if clks:
            n.props["clocks"] = fmt_u32_cells(clks)
        if dual_voter:
            n.props["qcom,bcm-voters"] = fmt_u32_cells([bcm_ph, bcm_ph])
            n.props["qcom,bcm-voter-names"] = r'"hlos\0disp"'
        else:
            n.props["qcom,bcm-voters"] = fmt_u32_cells([bcm_ph])
            n.props["qcom,bcm-voter-names"] = '"hlos"'
        if "phandle" in n.props:
            ph = parse_u32_cells(n.props["phandle"])[0]
        else:
            ph = alloc.alloc(key)
            n.props["phandle"] = f"<0x{ph:x}>"
        noc_ph[key] = ph

    # 4.19 cnss2 votes PCIe0 (45) -> EBI (512) through a non-active-only
    # msm-bus client, so the vote stays in the RPMh sleep set while APSS is
    # suspended and the QCA6390 can DMA under ADSP DRV. 5.15 cnss2 only reads
    # interconnects; carry the same table over with the default ALWAYS tag.
    cnss_path = "/soc/qcom,cnss-qca6390@b0000000"
    cnss = root.get(cnss_path)
    if cnss and "qcom,msm-bus,vectors-KBps" in cnss.props and "interconnects" not in cnss.props:
        vec = parse_u32_cells(cnss.props["qcom,msm-bus,vectors-KBps"] or "")
        cases = (parse_u32_cells(cnss.props.get("qcom,msm-bus,num-cases") or "") or [0])[0]
        paths = (parse_u32_cells(cnss.props.get("qcom,msm-bus,num-paths") or "") or [0])[0]
        if (vec is None or paths != 1 or not cases or len(vec) != cases * 4 or
                any(vec[i * 4:i * 4 + 2] != [45, 512] for i in range(cases))):
            raise SystemExit(
                f"{cnss_path}: unsupported msm-bus vector table "
                f"(paths={paths} cases={cases} cells={None if vec is None else len(vec)})"
            )
        cnss.props["interconnects"] = fmt_u32_cells([
            noc_ph["aggre2_noc"], 0x26, noc_ph["mc_virt"], 0x200,
        ])
        cnss.props["interconnect-names"] = '"pcie_to_ddr"'
        cnss.props["qcom,icc-path-count"] = "<0x01>"
        cnss.props["qcom,bus-bw-cfg-count"] = f"<0x{cases:02x}>"
        cnss.props["qcom,bus-bw-cfg"] = fmt_u32_cells(
            [c for i in range(cases) for c in vec[i * 4 + 2:i * 4 + 4]]
        )
        report["cnss_icc_migrated"].append(cnss_path)

    ufs = root.get("/soc/ufshc@1d84000")
    if ufs:
        ufs.props["interconnects"] = fmt_u32_cells([
            noc_ph["aggre1_noc"], 0x2d, noc_ph["mc_virt"], 0x200,
            noc_ph["gem_noc"], 0x02, noc_ph["config_noc"], 0x222,
        ])
        ufs.props["interconnect-names"] = r'"ufs-ddr\0cpu-ufs"'
        ufs.props["qcom,ufs-bus-bw,name"] = '"ufshc_mem"'
        ufs.props["qcom,ufs-bus-bw,num-cases"] = "<0x1a>"
        ufs.props["qcom,ufs-bus-bw,num-paths"] = "<0x02>"
        ufs.props["qcom,ufs-bus-bw,vectors-KBps"] = (
            "<0x00 0x00 0x00 0x00 0x39a 0x00 0x3e8 0x00 0x734 0x00 0x3e8 0x00 "
            "0xe68 0x00 0x3e8 0x00 0x1cd0 0x00 0x3e8 0x00 0x734 0x00 0x3e8 0x00 "
            "0xe68 0x00 0x3e8 0x00 0x1cd0 0x00 0x3e8 0x00 0x39a0 0x00 0x3e8 0x00 "
            "0x1f334 0x00 0x3e8 0x00 0x3e667 0x00 0x3e8 0x00 0x200000 0x00 0x19000 0x00 "
            "0x400000 0x00 0x32000 0x00 0x3e667 0x00 0x3e8 0x00 0x7cccd 0x00 0x3e8 0x00 "
            "0x400000 0x00 0x32000 0x00 0x800000 0x00 0x64000 0x00 0x247ae 0x00 0x3e8 0x00 "
            "0x48ccd 0x00 0x3e8 0x00 0x200000 0x00 0x19000 0x00 0x400000 0x00 0x32000 0x00 "
            "0x48ccd 0x00 0x3e8 0x00 0x9199a 0x00 0x3e8 0x00 0x400000 0x00 0x32000 0x64000 "
            "0x800000 0x00 0x64000 0x64000 0x74a000 0x00 0x4b000 0x00>"
        )

    apps_smmu = root.get("/soc/apps-smmu@15000000")
    if apps_smmu:
        apps_smmu.props["qcom,active-only"] = None
        apps_smmu.props["interconnects"] = fmt_u32_cells([
            noc_ph["system_noc"], 0x35, noc_ph["config_noc"], 0x210,
        ])
        tbu_iova = {
            "anoc_1_tbu@15185000": "<0x24>",
            "anoc_2_tbu@15189000": "<0x24>",
            "anoc_1_pcie_tbu@151a1000": "<0x24>",
            "adsp_tbu@1519d000": "<0x20>",
            "compute_dsp_0_tbu@15199000": "<0x20>",
            "compute_dsp_1_tbu@15195000": "<0x20>",
            "mnoc_hf_0_tbu@1518d000": "<0x20>",
            "mnoc_hf_1_tbu@15191000": "<0x20>",
            "mnoc_sf_0_tbu@151a5000": "<0x20>",
            "mnoc_sf_1_tbu@151a9000": "<0x20>",
        }
        for tname, width in tbu_iova.items():
            tnode = apps_smmu.children.get(tname)
            if tnode and "qcom,iova-width" not in tnode.props:
                tnode.props["qcom,iova-width"] = width

    kgsl_smmu_tbu = root.get("/soc/kgsl-smmu@3da0000")
    if kgsl_smmu_tbu:
        for tname in ("gfx_0_tbu@3dc5000", "gfx_1_tbu@3dc9000"):
            tnode = kgsl_smmu_tbu.children.get(tname)
            if tnode and "qcom,iova-width" not in tnode.props:
                tnode.props["qcom,iova-width"] = "<0x31>"

    ssusb = root.get("/soc/ssusb@a600000")
    if ssusb:
        ssusb.props["interconnects"] = fmt_u32_cells([
            noc_ph["aggre1_noc"], 0x2e, noc_ph["mc_virt"], 0x200,
            noc_ph["aggre1_noc"], 0x2e, noc_ph["config_noc"], 0x211,
            noc_ph["gem_noc"], 0x02, noc_ph["config_noc"], 0x223,
        ])
        ssusb.props["interconnect-names"] = r'"usb-ddr\0usb-ipa\0ddr-usb"'
        ssusb.props["qcom,interconnect-values-nom"] = "<0xf4240 0x1312d0 0x00 0x960 0x00 0x9c40>"
        ssusb.props["qcom,interconnect-values-svs"] = "<0x3a980 0xaae60 0x00 0x960 0x00 0x9c40>"
        # The stock DTBO injects extcon = <&qcom,usb-pdphy …> into this node.
        # dwc3_msm_probe() only calls dwc3_ext_event_notify() inside its
        # "no extcon, no role-switch" branch, so with extcon present the OTG
        # state machine (and therefore dwc3_msm_core_init(), which populates
        # the dwc3@a600000 child and registers the UDC) is never started
        # unless this 5.15 vendor property is present. Without it the board
        # boots with /sys/class/udc empty and every gadget bind fails -19
        # until a cable/extcon event arrives.
        ssusb.props["qcom,msm-probe-core-init"] = None

    # --- R08: Core SoC contract fixes ---
    scm = root.ensure("/firmware/qcom_scm")
    if "compatible" not in scm.props:
        scm.props["compatible"] = '"qcom,scm"'

    shmbridge = root.ensure("/firmware/qtee_shmbridge")
    shmbridge.props["compatible"] = '"qcom,tee-shared-memory-bridge"'
    shmbridge.props["qcom,skip-mem-protection"] = None

    dma_dev = root.ensure("/soc/dma_dev")
    dma_dev.props["compatible"] = '"qcom,iommu-dma"'
    cma_node = root.get("/reserved-memory/linux,cma")
    if cma_node is not None:
        if "phandle" in cma_node.props:
            cma_ph = parse_u32_cells(cma_node.props["phandle"])[0]
        else:
            cma_ph = alloc.alloc("linux_cma")
            cma_node.props["phandle"] = f"<0x{cma_ph:x}>"
        dma_dev.props["memory-region"] = f"<0x{cma_ph:x}>"

    # Camera 5.15 base DT contracts (matches Find X3 boot52 / camera-impl):
    # - /soc/qcom,cam-sync for camera component master binding
    # - 4-clock camcc, 7-clock CPAS (without 4.19 gcc_ahb_clk) + AHB/MNOC ICC
    # - cam_smmu simple-bus + per-bank cam-smmu-label + ICP enable
    # - a5@ac00000 migrated from 4.19 qcom,cam-a5 to 5.15 qcom,cam-icp_v1
    # - num-icp=1 and cpas-cdm1/2 disabled (Kona shares cpas-cdm0)
    cam_sync = soc.children.get("qcom,cam-sync")
    if cam_sync is None:
        cam_sync = DTNode("qcom,cam-sync")
        soc.children["qcom,cam-sync"] = cam_sync
    cam_sync.props["compatible"] = '"qcom,cam-sync"'
    cam_sync.props["status"] = '"okay"'

    camcc = root.get("/soc/qcom,camcc@ad00000")
    if camcc is not None and rpmhcc_ph is not None and sleep_ph is not None:
        camcc.props["clock-names"] = r'"iface\0bi_tcxo\0bi_tcxo_ao\0sleep_clk"'
        camcc.props["clocks"] = fmt_u32_cells([
            gcc_phandle, 0x0a, rpmhcc_ph, 0, rpmhcc_ph, 1, sleep_ph, 0,
        ])

    cam_cpas = root.get("/soc/qcom,cam-cpas@ac40000")
    if cam_cpas is not None:
        cnames = cam_cpas.props.get("clock-names") or ""
        if cnames.startswith(r'"gcc_ahb_clk\0'):
            cam_cpas.props["clock-names"] = '"' + cnames[len(r'"gcc_ahb_clk\0'):]
            cpas_clks = parse_u32_cells(cam_cpas.props.get("clocks") or "")
            if cpas_clks and len(cpas_clks) == 16:
                cam_cpas.props["clocks"] = fmt_u32_cells(cpas_clks[2:])
            cpas_rates = parse_u32_cells(cam_cpas.props.get("clock-rates") or "")
            if cpas_rates and len(cpas_rates) == 64:
                cam_cpas.props["clock-rates"] = fmt_u32_cells(
                    [v for idx, v in enumerate(cpas_rates) if idx % 8 != 0]
                )
        cam_cpas.props["interconnects"] = fmt_u32_cells([
            noc_ph["gem_noc"], 0x02, noc_ph["config_noc"], 0x205,
        ])
        cam_cpas.props["interconnect-names"] = '"cam_ahb"'
        cam_cpas.props["cam-ahb-num-cases"] = "<0x08>"
        cam_cpas.props["cam-ahb-bw-KBps"] = (
            "<0x00 0x00 0x00 0x12c00 0x00 0x12c00 0x00 0x249f0 "
            "0x00 0x249f0 0x00 0x493e0 0x00 0x493e0 0x00 0x493e0>"
        )
        l3_specs = {
            "level3-rt0-rd-wr-sum": (0x0d, '"cam_hf_0_mnoc"'),
            "level3-nrt0-rd-wr-sum": (0x0f, '"cam_sf_0_mnoc"'),
            "level3-nrt1-rd-wr-sum": (0x0e, '"cam_sf_icp_mnoc"'),
        }
        for l3_name, (port_id, icc_name) in l3_specs.items():
            mnoc = root.get(f"/soc/qcom,cam-cpas@ac40000/camera-bus-nodes/level3-nodes/{l3_name}/qcom,axi-port-mnoc")
            if mnoc is not None:
                mnoc.props["interconnects"] = fmt_u32_cells([
                    noc_ph["mmss_noc"], port_id, noc_ph["mc_virt"], 0x200,
                ])
                mnoc.props["interconnect-names"] = icc_name

    cam_smmu = root.get("/soc/qcom,cam_smmu")
    if cam_smmu is not None:
        cam_smmu.props["compatible"] = r'"qcom,msm-cam-smmu\0simple-bus"'
        smmu_labels = {
            "msm_cam_icp_fw": ("icp", True),
            "msm_cam_smmu_icp": ("icp", True),
            "msm_cam_smmu_cpas_cdm": ("cpas-cdm", False),
            "msm_cam_smmu_fd": ("fd", False),
            "msm_cam_smmu_ife": ("ife", False),
            "msm_cam_smmu_jpeg": ("jpeg", False),
            "msm_cam_smmu_secure": ("cam-secure", False),
        }
        for cname, (lbl, set_ok) in smmu_labels.items():
            cb = cam_smmu.children.get(cname)
            if cb is not None:
                cb.props["cam-smmu-label"] = f'"{lbl}"'
                if set_ok:
                    cb.props["status"] = '"okay"'

    cam_icp = root.get("/soc/qcom,cam-icp")
    if cam_icp is not None:
        cam_icp.props["num-icp"] = "<0x01>"
        cam_icp.props["status"] = '"okay"'

    cam_a5 = root.get("/soc/qcom,a5@ac00000")
    if cam_a5 is not None:
        cam_a5.props["compatible"] = '"qcom,cam-icp_v1"'
        cam_a5.props["reg-names"] = r'"icp_qgic\0icp_sierra\0icp_csr"'
        cam_a5.props["interrupt-names"] = '"icp"'
        cam_a5.props["icp-version"] = "<0x100>"
        cam_a5.props["qos-val"] = "<0xa0a>"
        cam_a5.props["status"] = '"okay"'

    for cam_hw in ("/soc/qcom,ipe0", "/soc/qcom,bps"):
        n = root.get(cam_hw)
        if n is not None:
            n.props["status"] = '"okay"'

    for dis_cdm in ("/soc/qcom,cpas-cdm1@acb4200", "/soc/qcom,cpas-cdm2@acc3200"):
        n = root.get(dis_cdm)
        if n is not None:
            n.props["status"] = '"disabled"'

    pdc = root.get("/soc/interrupt-controller@b220000")
    if pdc and '"qcom,pdc"' not in (pdc.props.get("compatible") or ""):
        pdc.props["compatible"] = r'"qcom,kona-pdc\0qcom,pdc"'

    tlmm = root.get("/soc/pinctrl@f000000")
    if tlmm:
        tlmm.props["gpio-reserved-ranges"] = "<0x1c 0x04 0x28 0x04>"
        for wcd in ("wcd938x_reset_active", "wcd938x_reset_sleep"):
            mux = tlmm.get(f"{wcd}/mux")
            if mux and mux.props.get("function") == '"func2"':
                mux.props["function"] = '"gpio"'

    disp_rsc = root.get("/soc/rsc@af20000")
    if disp_rsc:
        disp_rsc.props["qcom,drv-count"] = "<0x01>"
        if dispcc and "phandle" in dispcc.props:
            dispcc_ph = parse_u32_cells(dispcc.props["phandle"])[0]
            disp_rsc.props["clocks"] = fmt_u32_cells([dispcc_ph, 0x34])
        drv0 = disp_rsc.children.get("drv@0")
        if drv0 is None:
            drv0 = DTNode("drv@0")
            disp_rsc.children["drv@0"] = drv0
        drv0.props["qcom,drv-id"] = "<0x00>"
        drv0.props["qcom,tcs-offset"] = "<0x1c00>"
        chan0 = drv0.children.get("channel@0")
        if chan0 is None:
            chan0 = DTNode("channel@0")
            drv0.children["channel@0"] = chan0
        chan0.props["qcom,tcs-config"] = (
            "<0x02 0x00 0x00 0x01 0x01 0x01 0x03 0x00 0x04 0x00>")
        sde_rsc = disp_rsc.children.pop("sde_rsc_rpmh", None)
        if sde_rsc is not None:
            drv0.children["sde_rsc_rpmh"] = sde_rsc
            if syms:
                for sk, sv in list(syms.props.items()):
                    if sv == '"/soc/rsc@af20000/sde_rsc_rpmh"':
                        syms.props[sk] = '"/soc/rsc@af20000/drv@0/sde_rsc_rpmh"'

    # --- R09: USB QMP PHYs (all nodes: 3->2 + strip 0xffffffff + reg-offset<=14 + pipe_clk) + DWC3 + MDSS/KGSL/GMU ---
    for path, node in root.walk():
        if "qcom,qmp-phy-init-seq" in node.props and node.props["qcom,qmp-phy-init-seq"]:
            cells = parse_u32_cells(node.props["qcom,qmp-phy-init-seq"])
            if cells:
                if len(cells) % 3 == 0:
                    compact = []
                    for i in range(0, len(cells), 3):
                        compact.extend((cells[i], cells[i + 1]))
                else:
                    compact = list(cells)
                while len(compact) >= 2 and compact[-2] == 0xffffffff and compact[-1] == 0xffffffff:
                    compact = compact[:-2]
                node.props["qcom,qmp-phy-init-seq"] = fmt_u32_cells(compact)

    ssphy = root.get("/soc/ssphy@88e8000")
    if ssphy:
        if "qcom,qmp-phy-reg-offset" in ssphy.props and ssphy.props["qcom,qmp-phy-reg-offset"]:
            ro = parse_u32_cells(ssphy.props["qcom,qmp-phy-reg-offset"])
            if ro and len(ro) == 15 and ro[7] == 0x2a18 and ro[13] == 0x0c:
                ro = ro[:7] + ro[8:13] + ro[14:]
                ssphy.props["qcom,qmp-phy-reg-offset"] = fmt_u32_cells(ro)
        if "clocks" in ssphy.props and ssphy.props["clocks"]:
            sc = parse_u32_cells(ssphy.props["clocks"])
            if sc:
                new_sc, idx = [], 0
                while idx < len(sc):
                    if idx + 1 < len(sc) and sc[idx] == gcc_phandle and sc[idx + 1] == 0x01:
                        new_sc.append(pipe_ph)
                        idx += 2
                    else:
                        new_sc.append(sc[idx])
                        idx += 1
                ssphy.props["clocks"] = fmt_u32_cells(new_sc)

    ssphy2 = root.get("/soc/ssphy@88eb000")
    ssusb2 = root.get("/soc/ssusb@a800000")
    if ssphy2 and ssusb2 and ssusb2.props.get("status") == '"disabled"':
        ssphy2.props["status"] = '"disabled"'

    dwc3 = root.get("/soc/ssusb@a600000/dwc3@a600000")
    if dwc3:
        if dwc3.props.get("dr_mode") == '"drd"':
            dwc3.props["dr_mode"] = '"otg"'
        if dwc3.props.get("dr_mode") == '"otg"' and "usb-role-switch" not in dwc3.props:
            dwc3.props["usb-role-switch"] = None

    mdp = root.get("/soc/qcom,mdss_mdp@ae00000")
    if mdp:
        mdp.props["qcom,sde-ubwc-version"] = "<0x40000000>"
        # 5.15 sde_hw_catalog.c reads qcom,sde-qseed-sw-lib-rev (renamed from
        # 4.19 qcom,sde-qseed-type) to enable QSEED3Lite on VIG0..3 + dest-scaler.
        if "qcom,sde-qseed-type" in mdp.props and "qcom,sde-qseed-sw-lib-rev" not in mdp.props:
            mdp.props["qcom,sde-qseed-sw-lib-rev"] = mdp.props["qcom,sde-qseed-type"]
        if (mdp.props.get("qcom,sde-qseed-sw-lib-rev") == '"qseedv3lite"'
                and "qcom,sde-qseed-scalar-version" not in mdp.props):
            mdp.props["qcom,sde-qseed-scalar-version"] = "<0x3000>"
        # 5.15 sde_hw_catalog.c parses qcom,sde-highest-bank-bit as
        # (ddr_type, bank_bit) pairs (0 = wildcard DDR type); a single 4.19
        # cell like <0x03> fails validation and silently falls back to 2, while
        # a wildcard <0x00 0x03> forces HBB=16 on LPDDR4X (0x7) boards and
        # mismatches KGSL (adreno_a6xx.c) / msm_vidc (msm_vidc_platform.c)
        # which override LPDDR4/4X to HBB=15 (encoded 0x02).
        hbb = parse_u32_cells(mdp.props.get("qcom,sde-highest-bank-bit") or "")
        if hbb and (len(hbb) == 1 or (len(hbb) == 2 and hbb[0] == 0)):
            lpddr5_hbb = hbb[-1]
            lpddr4_hbb = min(lpddr5_hbb, 0x02)
            mdp.props["qcom,sde-highest-bank-bit"] = fmt_u32_cells([
                0x06, lpddr4_hbb,
                0x07, lpddr4_hbb,
                0x08, lpddr5_hbb,
            ])
        mdp.props["interconnects"] = fmt_u32_cells([
            noc_ph["mmss_noc"], 0x21, noc_ph["mc_virt"], 0x200,
            noc_ph["mmss_noc"], 0x22, noc_ph["mc_virt"], 0x200,
            noc_ph["gem_noc"], 0x02, noc_ph["config_noc"], 0x20e,
        ])
        mdp.props["interconnect-names"] = r'"qcom,sde-data-bus0\0qcom,sde-data-bus1\0qcom,sde-reg-bus"'
        # 5.15 sde_power_reg_bus_parse reads a flat
        # qcom,sde-reg-bus,vectors-KBps (VOTE_INDEX_MAX*2 cells) on the
        # mdss node; 4.19 keeps those vectors only in the child node's
        # qcom,msm-bus,vectors-KBps (src,dst,ab,ib) rows. Flatten the
        # (ab,ib) columns, as boot52 does.
        regbus_child = mdp.children.get("qcom,sde-reg-bus")
        if regbus_child is not None:
            vec = parse_u32_cells(
                regbus_child.props.get("qcom,msm-bus,vectors-KBps", ""))
            flat = []
            for idx in range(0, len(vec) - 3, 4):
                flat.extend((vec[idx + 2], vec[idx + 3]))
            if len(flat) == 8:
                mdp.props["qcom,sde-reg-bus,vectors-KBps"] = (
                    fmt_u32_cells(flat))
        unsec_cb = mdp.children.get("qcom,smmu_sde_unsec_cb")
        if unsec_cb:
            rsvd0 = root.get("/reserved-memory")
            splash_ph = None
            if rsvd0:
                for rname, rnode in rsvd0.children.items():
                    if rname.startswith("cont_splash_region@"):
                        if "phandle" in rnode.props:
                            splash_ph = parse_u32_cells(rnode.props["phandle"])[0]
                        else:
                            splash_ph = alloc.alloc("cont_splash_region")
                            rnode.props["phandle"] = f"<0x{splash_ph:x}>"
                        break
            unsec_cb.props["qcom,mdp-only-splash-memory"] = f"<0x{splash_ph:x}>" if splash_ph is not None else None

    kgsl = root.get("/soc/qcom,kgsl-3d0@3d00000")
    if kgsl:
        kgsl.props["interconnects"] = fmt_u32_cells([noc_ph["gem_noc"], 0x14, noc_ph["mc_virt"], 0x200])
        kgsl.props["interconnect-names"] = '"gpu_icc_path"'
        cnames = kgsl.props.get("clock-names") or ""
        if cnames.endswith(r'\0l3_vote"'):
            kgsl.props["clock-names"] = cnames[: -len(r'\0l3_vote"')] + '"'
            kclks = parse_u32_cells(kgsl.props.get("clocks", ""))
            if kclks and len(kclks) == 12:
                kgsl.props["clocks"] = fmt_u32_cells(kclks[:10])
        # R12: 5.15 graphics-kernel alignment (matches verified Find X3 E5BJ):
        # (a) drop nvmem-cells so adreno_read_speed_bin() returns 0 without
        #     requiring nvmem_qfprom / qfprom devlink;
        # (b) populate mandatory qcom,level (from operating-points-v2) and
        #     generic qcom,bus-freq/min/max on every nonzero pwrlevel, strip
        #     4.19 acd/throttle and >587 MHz overclock bins;
        # (c) add vddcx-supply to qcom,kgsl-iommu@3da0000.
        kgsl.props.pop("nvmem-cells", None)
        kgsl.props.pop("nvmem-cell-names", None)
        kgsl.props.setdefault("qcom,bus-table-cnoc", "<0x00 0x64>")
        kgsl.props.setdefault("qcom,bus-table-ddr", "<0x00 0xbebc2 0x11e1a3 0x1ae1b6 0x209a8e 0x28973c 0x2dc6c0 0x3c9e30 0x5caf6a 0x6b86db 0x7cb163 0xa3140c>")
        kgsl.props.setdefault("qcom,bus-table-ddr7", "<0x00 0xbebc2 0x11e1a3 0x1ae1b6 0x209a8e 0x28973c 0x2dc6c0 0x3c9e30 0x50a524 0x5caf6a 0x6b86db 0x7cb163>")
        kgsl.props.setdefault("qcom,bus-table-ddr8", "<0x00 0xbebc2 0x11e1a3 0x1ae1b6 0x209a8e 0x28973c 0x2dc6c0 0x3c9e30 0x5caf6a 0x6b86db 0x7cb163 0xa3140c>")

        opp_levels: dict[int, int] = {
            587000000: 0x100,
            525000000: 0xe0,
            510000000: 0xe0,
            490000000: 0xc0,
            441600000: 0x90,
            400000000: 0x80,
            330000000: 0x80,
            305000000: 0x40,
            205000000: 0x40,
            150000000: 0x40,
        }
        # Active Kona RPMh ARC corners (include/dt-bindings/power/qcom-rpmpd.h).
        # Find X3 (SM8250-AC) 4.19 gpu-opp-table_v2 stores legacy corner indices
        # (0x04..0xee) rather than RPMh ARC values; only adopt table entries when
        # the entire table uses valid active RPMh ARC corners.
        opp_ph = parse_u32_cells(kgsl.props.get("operating-points-v2") or "")
        if opp_ph:
            for _p, node in root.walk():
                ph = parse_u32_cells(node.props.get("phandle") or "")
                if ph and ph[0] == opp_ph[0]:
                    parsed_opps: list[tuple[int, int]] = []
                    for cn in node.children.values():
                        hz = parse_u32_cells(cn.props.get("opp-hz") or "")
                        uv = parse_u32_cells(cn.props.get("opp-microvolt") or "")
                        if hz and uv:
                            freq = ((hz[0] << 32) | hz[1]) if len(hz) == 2 else hz[0]
                            parsed_opps.append((freq, uv[0]))
                    if parsed_opps and all(
                        uv in VALID_RPMH_GPU_CORNERS for _, uv in parsed_opps
                    ):
                        for freq, uv in parsed_opps:
                            opp_levels[freq] = uv
                    break

        bins = kgsl.children.get("qcom,gpu-pwrlevel-bins")
        if bins:
            for bname, bnode in bins.children.items():
                if not bname.startswith("qcom,gpu-pwrlevels-"):
                    continue
                bnode.props.pop("qcom,throttle-pwrlevel", None)
                orig_levels = list(bnode.children.values())
                kept: list[DTNode] = []
                dropped = 0
                for lv in orig_levels:
                    fcells = parse_u32_cells(lv.props.get("qcom,gpu-freq") or "")
                    freq = fcells[0] if fcells else 0
                    if freq > 587000000:
                        dropped += 1
                        continue
                    kept.append(lv)
                new_children: OrderedDict[str, DTNode] = OrderedDict()
                for idx, lv in enumerate(kept):
                    lv.name = f"qcom,gpu-pwrlevel@{idx}"
                    lv.props["reg"] = fmt_u32_cells([idx])
                    lv.props.pop("qcom,acd-level", None)
                    fcells = parse_u32_cells(lv.props.get("qcom,gpu-freq") or "")
                    freq = fcells[0] if fcells else 0
                    if freq > 0:
                        if freq not in opp_levels:
                            raise SystemExit(
                                f"R12 FAIL: unknown GPU freq {freq} in {bname}/{lv.name}"
                            )
                        lv.props["qcom,level"] = fmt_u32_cells([opp_levels[freq]])
                        for key in ("qcom,bus-freq", "qcom,bus-min", "qcom,bus-max"):
                            if key not in lv.props:
                                fallback = lv.props.get(key + "-ddr8") or lv.props.get(key + "-ddr7")
                                if fallback:
                                    lv.props[key] = fallback
                    new_children[lv.name] = lv
                bnode.children = new_children
                if dropped > 0 and "qcom,initial-pwrlevel" in bnode.props:
                    init_c = parse_u32_cells(bnode.props["qcom,initial-pwrlevel"] or "")
                    if init_c:
                        bnode.props["qcom,initial-pwrlevel"] = fmt_u32_cells([max(0, init_c[0] - dropped)])

        rsvd = root.get("/reserved-memory")
        if rsvd:
            for rname, rnode in rsvd.children.items():
                if rname.startswith("pil_gpu_region@"):
                    if "phandle" in rnode.props:
                        gpu_mem_ph = parse_u32_cells(rnode.props["phandle"])[0]
                    else:
                        gpu_mem_ph = alloc.alloc("pil_gpu_region")
                        rnode.props["phandle"] = f"<0x{gpu_mem_ph:x}>"
                    zap = kgsl.children.get("zap-shader") or DTNode("zap-shader")
                    zap.props["memory-region"] = f"<0x{gpu_mem_ph:x}>"
                    kgsl.children["zap-shader"] = zap
                    break

    kgsl_iommu = root.get("/soc/qcom,kgsl-iommu@3da0000")
    if kgsl_iommu and "vddcx-supply" not in kgsl_iommu.props:
        cx_sup = kgsl.props.get("vddcx-supply") if kgsl else None
        if not cx_sup:
            gdsc = root.get("/soc/qcom,gdsc@3d9106c")
            if gdsc and "phandle" in gdsc.props:
                cx_sup = gdsc.props["phandle"]
        if cx_sup:
            kgsl_iommu.props["vddcx-supply"] = cx_sup

    gmu = root.get("/soc/qcom,gmu@3d6a000")
    kgsl_smmu = root.get("/soc/kgsl-smmu@3da0000")
    if gmu:
        gmu.props.pop("mboxes", None)
        gmu.props.pop("mbox-names", None)
        gmu.props["qcom,iommu-dma"] = '"disabled"'
        if kgsl_smmu and "phandle" in kgsl_smmu.props:
            smmu_ph = parse_u32_cells(kgsl_smmu.props["phandle"])[0]
            gmu.props["iommus"] = fmt_u32_cells([smmu_ph, 0x05, 0x400])

    dcvs_info = inject_kona_dcvs_memlat(root, alloc, noc_ph)
    if dcvs_info:
        report["dcvs_memlat"] = dcvs_info

    report["allocated_phandles"] = {k: hex(v) for k, v in alloc.allocated.items()}
    return report


def inject_kona_dcvs_memlat(
    root: DTNode,
    alloc: PhandleAllocator,
    noc_ph: dict[str, int],
) -> dict | None:
    """Inject 5.15 Kona qcom,pmu, qcom,dcvs, qcom,memlat and bwmon4/5 bindings."""
    soc = root.get("/soc")
    cpus = root.get("/cpus")
    if soc is None or cpus is None or "mc_virt" not in noc_ph or "gem_noc" not in noc_ph:
        return None
    if "qcom,dcvs" in soc.children:
        return None

    cpu_phs: list[int] = []
    for cname in PSCI_CPUIDLE_CPUS:
        cnode = cpus.children.get(cname)
        ph = parse_u32_cells(cnode.props.get("phandle") or "") if cnode else None
        if not ph:
            return None
        cpu_phs.append(ph[0])

    silver_cpus = fmt_u32_cells(cpu_phs[0:4])
    gold_all_cpus = fmt_u32_cells(cpu_phs[4:8])
    gold_only_cpus = fmt_u32_cells(cpu_phs[4:7])
    prime_cpu = fmt_u32_cells([cpu_phs[7]])

    pmu = DTNode("qcom,pmu")
    pmu.props["compatible"] = '"qcom,pmu"'
    pmu.props["qcom,pmu-events-tbl"] = (
        "<0x08 0xff 0xff 0xff 0x11 0xff 0xff 0xff "
        "0x17 0xff 0xff 0xff 0x2a 0xff 0xff 0xff>"
    )
    soc.children["qcom,pmu"] = pmu

    ddr_tbl_ph = alloc.alloc("dcvs_ddr_freq_tbl")
    llcc_tbl_ph = alloc.alloc("dcvs_llcc_freq_tbl")
    ddrqos_tbl_ph = alloc.alloc("dcvs_ddrqos_freq_tbl")
    gold_ddr_tbl_ph = alloc.alloc("memlat_gold_ddr_tbl")
    gold_compute_ddr_tbl_ph = alloc.alloc("memlat_gold_compute_ddr_tbl")

    def make_ddr_split_node(
        name: str, ph: int, prop: str, ddr4_tbl: str, ddr5_tbl: str
    ) -> DTNode:
        parent = DTNode(name)
        parent.props["phandle"] = f"<0x{ph:x}>"
        for cname, dtype, tbl in (
            ("ddr4-tbl", 7, ddr4_tbl),
            ("ddr5-tbl", 8, ddr5_tbl),
        ):
            child = DTNode(cname)
            child.props["qcom,ddr-type"] = fmt_u32_cells([dtype])
            child.props[prop] = tbl
            parent.children[cname] = child
        return parent

    soc.children["ddr-freq-table"] = make_ddr_split_node(
        "ddr-freq-table",
        ddr_tbl_ph,
        "qcom,freq-tbl",
        "<0x30d40 0x493e0 0x6e1b8 0x858b8 0xa6428 0xbb800 "
        "0xf84c8 0x14a518 0x17ba38 0x1b86e0 0x1fec10>",
        "<0x30d40 0x493e0 0x6e1b8 0x858b8 0xa6428 0xbb800 "
        "0xf84c8 0x17ba38 0x1b86e0 0x1fec10 0x29bf60>",
    )
    soc.children["qcom,gold-ddr-tbl"] = make_ddr_split_node(
        "qcom,gold-ddr-tbl",
        gold_ddr_tbl_ph,
        "qcom,cpufreq-memfreq-tbl",
        "<0x493e0 0x30d40 0xa8c00 0x6e1b8 0xc4e00 0x858b8 0xf8700 0xbb800 "
        "0x12c000 0xf84c8 0x180600 0x14a518 0x1b8a00 0x17ba38 0x21fc00 0x1b86e0 "
        "0x245400 0x1fec10>",
        "<0x493e0 0x30d40 0xa8c00 0x6e1b8 0xc4e00 0x858b8 0xf8700 0xbb800 "
        "0x12c000 0xf84c8 0x1b8a00 0x17ba38 0x21fc00 0x1b86e0 0x245400 0x1fec10 "
        "0x25cb00 0x29bf60>",
    )
    soc.children["qcom,gold-compute-ddr-tbl"] = make_ddr_split_node(
        "qcom,gold-compute-ddr-tbl",
        gold_compute_ddr_tbl_ph,
        "qcom,cpufreq-memfreq-tbl",
        "<0x1b8a00 0x30d40 0x245400 0xf84c8 0x2625a0 0x1fec10>",
        "<0x1b8a00 0x30d40 0x245400 0xf84c8 0x2625a0 0x29bf60>",
    )

    for name, ph, tbl in (
        (
            "llcc-freq-table",
            llcc_tbl_ph,
            "<0x249f0 0x493e0 0x71c58 0x927c0 0xc4c70 0xe3c78 0xf4240>",
        ),
        ("ddrqos-freq-table", ddrqos_tbl_ph, "<0x00 0x01>"),
    ):
        n = DTNode(name)
        n.props["phandle"] = f"<0x{ph:x}>"
        n.props["qcom,freq-tbl"] = tbl
        soc.children[name] = n

    l3_ph = alloc.alloc("dcvs_l3")
    l3_sp_ph = alloc.alloc("dcvs_l3_sp")
    ddr_ph = alloc.alloc("dcvs_ddr")
    ddr_sp_ph = alloc.alloc("dcvs_ddr_sp")
    llcc_ph = alloc.alloc("dcvs_llcc")
    llcc_sp_ph = alloc.alloc("dcvs_llcc_sp")
    ddrqos_ph = alloc.alloc("dcvs_ddrqos")
    ddrqos_sp_ph = alloc.alloc("dcvs_ddrqos_sp")

    dcvs = DTNode("qcom,dcvs")
    dcvs.props["#address-cells"] = "<0x01>"
    dcvs.props["#size-cells"] = "<0x01>"
    dcvs.props["compatible"] = '"qcom,dcvs"'
    dcvs.props["ranges"] = None

    l3 = DTNode("l3")
    l3.props["compatible"] = '"qcom,dcvs-hw"'
    l3.props["phandle"] = f"<0x{l3_ph:x}>"
    l3.props["qcom,bus-width"] = "<0x20>"
    l3.props["qcom,dcvs-hw-type"] = "<0x02>"
    l3.props["reg"] = "<0x18590000 0x1000 0x18590100 0xa0>"
    l3.props["reg-names"] = r'"l3-base\0l3tbl-base"'
    l3_sp = DTNode("sp")
    l3_sp.props["compatible"] = '"qcom,dcvs-path"'
    l3_sp.props["phandle"] = f"<0x{l3_sp_ph:x}>"
    l3_sp.props["qcom,dcvs-path-type"] = "<0x00>"
    l3_sp.props["qcom,shared-offset"] = "<0x320>"
    l3.children["sp"] = l3_sp
    dcvs.children["l3"] = l3

    mc_virt = noc_ph["mc_virt"]
    gem_noc = noc_ph["gem_noc"]
    for name, ph, sp_ph, bw, hw_type, tbl_ph, icc in (
        ("ddr", ddr_ph, ddr_sp_ph, 0x04, 0x00, ddr_tbl_ph, [mc_virt, 0x03, mc_virt, 0x200]),
        ("llcc", llcc_ph, llcc_sp_ph, 0x10, 0x01, llcc_tbl_ph, [gem_noc, 0x02, gem_noc, 0x22e]),
        ("ddrqos", ddrqos_ph, ddrqos_sp_ph, 0x01, 0x03, ddrqos_tbl_ph, [mc_virt, 0x03, mc_virt, 0x200]),
    ):
        hw = DTNode(name)
        hw.props["compatible"] = '"qcom,dcvs-hw"'
        hw.props["phandle"] = f"<0x{ph:x}>"
        hw.props["qcom,bus-width"] = fmt_u32_cells([bw])
        hw.props["qcom,dcvs-hw-type"] = fmt_u32_cells([hw_type])
        hw.props["qcom,freq-tbl"] = f"<0x{tbl_ph:x}>"
        sp = DTNode("sp")
        sp.props["compatible"] = '"qcom,dcvs-path"'
        sp.props["interconnects"] = fmt_u32_cells(icc)
        sp.props["phandle"] = f"<0x{sp_ph:x}>"
        sp.props["qcom,dcvs-path-type"] = "<0x00>"
        hw.children["sp"] = sp
        dcvs.children[name] = hw
    soc.children["qcom,dcvs"] = dcvs

    def make_mon(name: str, cpulist: str, tbl: str, compute: bool = False) -> DTNode:
        m = DTNode(name)
        m.props["compatible"] = '"qcom,memlat-mon"'
        if compute:
            m.props["qcom,compute-mon"] = None
        m.props["qcom,cpufreq-memfreq-tbl"] = tbl
        m.props["qcom,cpulist"] = cpulist
        m.props["qcom,sampling-enabled"] = None
        return m

    memlat = DTNode("qcom,memlat")
    memlat.props["compatible"] = '"qcom,memlat"'

    grp_specs = (
        (
            "ddr",
            0x2A,
            ddr_sp_ph,
            ddr_ph,
            (
                make_mon("silver", silver_cpus, "<0x493e0 0x30d40 0xb2200 0x6e1b8 0x114900 0x858b8 0x16da00 0xbb800 0x197d00 0xf84c8>"),
                make_mon("gold", gold_all_cpus, f"<0x{gold_ddr_tbl_ph:x}>"),
                make_mon("gold-compute", gold_all_cpus, f"<0x{gold_compute_ddr_tbl_ph:x}>", compute=True),
            ),
        ),
        (
            "llcc",
            0x2A,
            llcc_sp_ph,
            llcc_ph,
            (
                make_mon("silver", silver_cpus, "<0x493e0 0x249f0 0xb2200 0x493e0 0x16da00 0x71c58 0x197d00 0x927c0>"),
                make_mon("gold", gold_all_cpus, "<0x493e0 0x249f0 0xa8c00 0x493e0 0xf8700 0x71c58 0x12c000 0x927c0 0x1b8a00 0xc4c70 0x21fc00 0xe3c78 0x25cb00 0xf4240>"),
            ),
        ),
        (
            "l3",
            0x17,
            l3_sp_ph,
            l3_ph,
            (
                make_mon("silver", silver_cpus, "<0x493e0 0x493e0 0x62700 0x62700 0x7e900 0x7e900 0x9ab00 0x96000 0xc9900 0xb2200 0xe1000 0xc9900 0xfd200 0xe1000 0x114900 0xfd200 0x12c000 0x114900 0x156300 0x12c000 0x16da00 0x13ec00 0x197d00 0x151800>"),
                make_mon("gold", gold_only_cpus, "<0x493e0 0x493e0 0xc4e00 0x96000 0xf8700 0xb2200 0x12c000 0xe1000 0x19c800 0x12c000 0x1b8a00 0x13ec00 0x21fc00 0x151800>"),
                make_mon("prime", prime_cpu, "<0x493e0 0x493e0 0xc4e00 0x96000 0xf8700 0xb2200 0x12c000 0xe1000 0x19c800 0x12c000 0x1b8a00 0x13ec00 0x21fc00 0x151800>"),
            ),
        ),
        (
            "ddrqos",
            0x2A,
            ddrqos_sp_ph,
            ddrqos_ph,
            (
                make_mon("gold", gold_all_cpus, "<0x493e0 0x01 0x2dc6c0 0x02>"),
            ),
        ),
    )
    for gname, miss_ev, sp_ph, tgt_ph, mons in grp_specs:
        grp = DTNode(gname)
        grp.props["compatible"] = '"qcom,memlat-grp"'
        grp.props["qcom,miss-ev"] = fmt_u32_cells([miss_ev])
        grp.props["qcom,sampling-path"] = f"<0x{sp_ph:x}>"
        grp.props["qcom,target-dev"] = f"<0x{tgt_ph:x}>"
        for m in mons:
            grp.children[m.name] = m
        memlat.children[gname] = grp
    soc.children["qcom,memlat"] = memlat

    bwmon_migrated: list[str] = []
    bwmon4 = soc.children.get("qcom,cpu-cpu-llcc-bwmon@90b6400")
    if bwmon4 is not None:
        bwmon4.props["compatible"] = '"qcom,bwmon4"'
        bwmon4.props["qcom,target-dev"] = f"<0x{llcc_ph:x}>"
        bwmon_migrated.append("/soc/qcom,cpu-cpu-llcc-bwmon@90b6400")
    bwmon5 = soc.children.get("qcom,cpu-llcc-ddr-bwmon@9091000")
    if bwmon5 is not None:
        bwmon5.props["compatible"] = '"qcom,bwmon5"'
        bwmon5.props["qcom,target-dev"] = f"<0x{ddr_ph:x}>"
        bwmon_migrated.append("/soc/qcom,cpu-llcc-ddr-bwmon@9091000")

    return {
        "dcvs_hw": {"l3": hex(l3_ph), "ddr": hex(ddr_ph), "llcc": hex(llcc_ph), "ddrqos": hex(ddrqos_ph)},
        "bwmon_migrated": bwmon_migrated,
    }


# Valid active Qualcomm RPMh ARC voltage corners for Kona GPU (qcom-rpmpd.h).
VALID_RPMH_GPU_CORNERS = frozenset({
    0x30, 0x40, 0x50, 0x60, 0x80, 0x90, 0xC0, 0xE0, 0x100, 0x140, 0x150, 0x180, 0x1A0,
})


# PMIC5 ADC channels the 5.15 qcom-spmi-adc5 driver knows by name
# (drivers/iio/adc/qcom-spmi-adc5.c, adc5_chans_pmic[].datasheet_name).
# A 4.19 DTBO channel whose `reg` is outside this set makes the *whole*
# vadc@3100 probe fail with -EINVAL (qcom-spmi-adc5.c:1008-1011), which then
# pins smb5 -> qpnp-pdphy -> ssphy/ssusb through -EPROBE_DEFER and leaves the
# board without a UDC (no USB/adb). Those channel nodes only exist after the
# stock DTBO is applied, so the base DTB cannot edit them directly; instead we
# pre-create them with status="disabled", which survives the overlay merge and
# makes for_each_available_child_of_node() skip them.
# 0x99 is ADC5_SBUx ("chg_sbux"): smb5 requests it as IO channel
# "sbux_res" (smb5-lib.c) and fails probe with -ENOENT if it is absent, so
# it must stay enabled even though its 4.19 node name looks unusual.
ADC5_PMIC_VALID_REGS = frozenset({
    0x00, 0x01, 0x06, 0x07, 0x08, 0x09, 0x0E, 0x1E,
    0x2A, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50,
    0x52, 0x53, 0x54, 0x55, 0x6A, 0x83, 0x84, 0x99, 0xA5,
})


GPU_CORESIGHT_NODES = {
    "/soc/tpdm@6900000": ("coresight-tpdm-gpu", 0x6900000),
    "/soc/funnel@6902000": ("coresight-funnel-gpu", 0x6902000),
}


def check_gpu_coresight_config(board: str, config: Path) -> None:
    if board != "kebab":
        raise SystemExit("GATE FAIL: GPU CoreSight isolation is kebab-only")
    entries = [line.strip() for line in config.read_text().splitlines()
               if re.match(r"^(?:# )?CONFIG_CORESIGHT(?:=|\s|$)", line.strip())]
    if entries != ["# CONFIG_CORESIGHT is not set"]:
        raise SystemExit("GATE FAIL: require a generated kernel config with CONFIG_CORESIGHT unset")


def check_gpu_coresight_nodes(root: DTNode, *, merged: bool) -> None:
    for path, (name, base) in GPU_CORESIGHT_NODES.items():
        node = root.get(path)
        if (node is None or node.props.get("compatible") != '"arm,primecell"'
                or node.props.get("coresight-name") != f'"{name}"'
                or parse_u32_cells(node.props.get("reg") or "") != [base, 0x1000]):
            raise SystemExit(f"GATE FAIL: unexpected GPU CoreSight node at {path}")
        if merged and node.props.get("status") != '"disabled"':
            raise SystemExit(f"GATE FAIL: merged DT re-enabled {path}")


def disable_gpu_coresight(root: DTNode) -> list[str]:
    # Keep graph endpoints and phandles for the stock overlay and KGSL resources.
    check_gpu_coresight_nodes(root, merged=False)
    for path in GPU_CORESIGHT_NODES:
        root.get(path).props["status"] = '"disabled"'
    return list(GPU_CORESIGHT_NODES)


UNBOUND_SYNC_STATE_BASE_NODES = (
    # Legacy 4.19 PIL TZ loader nodes (5.15 has no qcom,pil-tz-generic;
    # video uses /soc/qcom,vidc@aa00000 and SPSS uses qcom_glink_spss).
    "/soc/qcom,venus@aab0000",
    "/soc/qcom,spss@1880000",
    # CoreSight AMBA trace nodes (CONFIG_CORESIGHT is unset in 5.15).
    "/soc/tpdm@6900000",
    "/soc/funnel@6902000",
    "/soc/tpdm@6c40000",
    "/soc/tpdm@6c41000",
    "/soc/tpdm@6c47000",
    "/soc/funnel@6c44000",
    # Legacy 4.19 msm-bus device (replaced by 5.15 qnoc-kona ICC).
    "/soc/ad-hoc-bus",
    # NPU subsystem (no 5.15 NPU driver stack).
    "/soc/qcom,msm_npu@9800000",
    "/soc/qcom,npucc@9980000",
    "/soc/qcom,npu-npu-llcc-bwmon@60300",
    "/soc/qcom,npudsp-npu-ddr-bwmon@70200",
    # DisplayPort (no DP driver bound on SM8250 5.15).
    "/soc/qcom,dp_display@ae90000",
    "/soc/qcom,mdss_dp_pll@c011000",
    # Unused / legacy peripherals with no 5.15 driver.
    "/soc/qcom,wil6210",
    "/soc/msm_tspp@8880000",
    "/soc/qrng@793000",
    "/soc/qcom,qup_uart@a90000",
)

# DTBO-introduced child nodes that have no 5.15 driver on SM8250 boards
# (single-panel phones have no secondary DSI display or slider Hall sensors).
UNBOUND_SYNC_STATE_DTBO_STUBS = {
    "qcom,dsi-display-secondary": ("qcom,dsi-display",),
    "magnachip@0C": ("oplus,hall-mxm1120",),
    "magnachip@0D": ("oplus,hall-mxm1120",),
}

_FW_DEVLINK_EXACT_PROPS = frozenset({
    "compatible",
    "clocks",
    "clock-names",
    "power-domains",
    "power-domain-names",
    "interconnects",
    "interconnect-names",
    "pinctrl-names",
})


def _is_fw_devlink_prop(prop_name: str) -> bool:
    return (
        prop_name in _FW_DEVLINK_EXACT_PROPS
        or prop_name.endswith("-supply")
        or prop_name.startswith("pinctrl-")
    )


def _status_is_enabled(val: str | None) -> bool:
    if not val:
        return False
    return val.strip().strip('"') in ("ok", "okay")


def disable_unbound_sync_state_nodes(
    root: DTNode, dtbo_root: DTNode | None
) -> dict[str, list[str]]:
    """Disable unbound 4.19 DT nodes so 5.15 fw_devlink sync_state can fire.

    Works across SM8250 boards (kebab, fx3):
    - Sets status="disabled" on known unbound base-DTB nodes.
    - If a stock DTBO fragment explicitly re-enables one of those nodes with
      status="ok"/"okay", strips its compatible and fw_devlink supplier
      references while preserving its phandle so fdtoverlay merges cleanly.
    - Pre-creates status="disabled" stubs for known unbound DTBO-only nodes
      (e.g. secondary DSI display, slider Hall sensors) when present in DTBO.
    """
    frag_targets: dict[str, str] = {}
    dtbo_reenabled: set[str] = set()
    if dtbo_root is not None:
        frag_targets = resolve_dtbo_fragment_targets(root, dtbo_root)
        for frag_name, tpath in frag_targets.items():
            frag = dtbo_root.children.get(frag_name)
            ov = frag.children.get("__overlay__") if frag else None
            if ov is not None and _status_is_enabled(ov.props.get("status")):
                dtbo_reenabled.add(tpath)

    base_disabled: list[str] = []
    dtbo_re_enabled_stripped: list[str] = []
    for path in UNBOUND_SYNC_STATE_BASE_NODES:
        node = root.get(path)
        if node is None:
            continue
        node.props["status"] = '"disabled"'
        if path in dtbo_reenabled:
            for k in list(node.props):
                if _is_fw_devlink_prop(k):
                    del node.props[k]
            dtbo_re_enabled_stripped.append(path)
        else:
            base_disabled.append(path)

    dtbo_stubs_disabled: list[str] = []
    if dtbo_root is not None:
        for frag_name, tpath in sorted(frag_targets.items()):
            frag = dtbo_root.children.get(frag_name)
            ov = frag.children.get("__overlay__") if frag else None
            if ov is None:
                continue
            for child_name, child in ov.children.items():
                expected_compats = UNBOUND_SYNC_STATE_DTBO_STUBS.get(child_name)
                if not expected_compats:
                    continue
                if child.props.get("status") == '"disabled"':
                    continue
                compat_val = child.props.get("compatible", "")
                if not any(c in compat_val for c in expected_compats):
                    continue
                stub_path = f"{tpath.rstrip('/')}/{child_name}"
                stub = root.ensure(stub_path)
                stub.props["status"] = '"disabled"'
                if stub_path not in dtbo_stubs_disabled:
                    dtbo_stubs_disabled.append(stub_path)

    return {
        "base_disabled": base_disabled,
        "dtbo_re_enabled_stripped": dtbo_re_enabled_stripped,
        "dtbo_stubs_disabled": dtbo_stubs_disabled,
    }


def check_unbound_sync_state_merged(
    merged_root: DTNode, sync_report: dict[str, list[str]]
) -> None:
    """Verify disabled/stripped unbound nodes survived stock DTBO merge."""
    for path in sync_report.get("base_disabled", []) + sync_report.get(
        "dtbo_stubs_disabled", []
    ):
        node = merged_root.get(path)
        if node is None:
            raise SystemExit(f"GATE FAIL: merged DT lost sync_state node {path}")
        if node.props.get("status") != '"disabled"':
            raise SystemExit(
                f"GATE FAIL: merged DT re-enabled sync_state node {path} "
                f"(status={node.props.get('status')!r})"
            )
    for path in sync_report.get("dtbo_re_enabled_stripped", []):
        node = merged_root.get(path)
        if node is None:
            raise SystemExit(
                f"GATE FAIL: merged DT lost stripped sync_state node {path}"
            )
        leftover = [k for k in node.props if _is_fw_devlink_prop(k)]
        if leftover:
            raise SystemExit(
                f"GATE FAIL: merged DT kept fw_devlink props on {path}: {leftover}"
            )


def disable_invalid_adc_channels(root: DTNode, dtbo_root: DTNode | None) -> list[str]:
    """Disable 4.19 DTBO ADC channels that have no PMIC5 table entry."""
    if dtbo_root is None:
        return []
    spmi_name = None
    for _path, node in root.walk():
        if node.name.startswith("qcom,spmi@"):
            spmi_name = node.name
            break
    if spmi_name is None:
        return []

    disabled: list[str] = []
    for path, node in dtbo_root.walk():
        if node.name != "vadc@3100":
            continue
        pmic = path.rstrip("/").split("/")[-2]
        for ch_name, ch in node.children.items():
            raw = ch.props.get("reg")
            if not raw:
                continue
            cells = parse_u32_cells(raw)
            if not cells or cells[0] in ADC5_PMIC_VALID_REGS:
                continue
            stub_path = f"/soc/{spmi_name}/{pmic}/vadc@3100/{ch_name}"
            stub = root.ensure(stub_path)
            stub.props["status"] = '"disabled"'
            disabled.append(f"{stub_path} reg=0x{cells[0]:x}")
    return disabled




S6E3HC3_GLOBAL_HBM_CASE_ID = 4
S6E3HC3_BL_NORMAL_MAX_DEFAULT = 0x7FF
S6E3HC3_BL_MAX_EXPECTED = 0xFFF


def resolve_dtbo_fragment_targets(root: DTNode, dtbo_root: DTNode) -> dict[str, str]:
    """Resolve DTBO fragment@N names to their base DTB target paths."""
    symbols = root.get("/__symbols__")
    sym_to_path: dict[str, str] = {}
    if symbols is not None:
        for sym, raw in symbols.props.items():
            if raw:
                sym_to_path[sym] = raw.strip().strip('"')

    targets: dict[str, str] = {}
    fixups = dtbo_root.get("/__fixups__")
    if fixups is not None:
        sep = chr(92) + "0"
        for sym, raw in fixups.props.items():
            if not raw or sym not in sym_to_path:
                continue
            for m in re.finditer(r'"([^"]*)"', raw):
                for tok in m.group(1).split(sep):
                    if tok.endswith(":target:0"):
                        frag_name = tok[:-len(":target:0")].lstrip("/")
                        if "/" not in frag_name:
                            targets[frag_name] = sym_to_path[sym]

    for frag_name, frag in dtbo_root.children.items():
        if not frag_name.startswith("fragment@") or frag_name in targets:
            continue
        tpath = frag.props.get("target-path")
        if tpath:
            targets[frag_name] = tpath.strip().strip('"')
    return targets


def inject_s6e3hc3_global_hbm(root: DTNode, dtbo_root: DTNode | None) -> list[dict]:
    """Inject 5.15 GLOBAL_HBM_CASE_4 properties for 4.19 S6E3HC3 panels."""
    if dtbo_root is None:
        return []
    targets = resolve_dtbo_fragment_targets(root, dtbo_root)
    injected: list[dict] = []
    seen_paths: set[str] = set()

    for frag_name, frag in dtbo_root.children.items():
        if not frag_name.startswith("fragment@"):
            continue
        ov = frag.children.get("__overlay__")
        if ov is None:
            continue
        target_path = targets.get(frag_name)
        if not target_path:
            continue
        for cname, child in ov.children.items():
            if child.props.get("oplus,mdss-dsi-vendor-name") != '"S6E3HC3"':
                continue
            bl_max = parse_u32_cells(child.props.get("qcom,mdss-dsi-bl-max-level") or "")
            if bl_max != [S6E3HC3_BL_MAX_EXPECTED]:
                continue
            if "oplus,dsi-global-hbm-case-id" in child.props:
                continue
            bl_norm_cells = parse_u32_cells(
                child.props.get("qcom,mdss-dsi-bl-normal-max-level") or ""
            )
            bl_norm = bl_norm_cells[0] if bl_norm_cells else S6E3HC3_BL_NORMAL_MAX_DEFAULT
            if not (0 < bl_norm <= S6E3HC3_BL_NORMAL_MAX_DEFAULT):
                raise ValueError(
                    f"unexpected S6E3HC3 bl-normal-max-level={bl_norm:#x} on {cname}"
                )
            stub_path = f"{target_path.rstrip('/')}/{cname}"
            if stub_path in seen_paths:
                continue
            seen_paths.add(stub_path)
            stub = root.ensure(stub_path)
            stub.props["oplus,dsi-bl-normal-max-level"] = f"<0x{bl_norm:x}>"
            stub.props["oplus,dsi-global-hbm-case-id"] = f"<0x{S6E3HC3_GLOBAL_HBM_CASE_ID:x}>"
            injected.append({
                "path": stub_path,
                "bl_normal_max": bl_norm,
                "global_hbm_case_id": S6E3HC3_GLOBAL_HBM_CASE_ID,
            })
    return injected

PSCI_CPUIDLE_DEFAULT_APSS_PARAM = 0x4100C244
PSCI_CPUIDLE_CPUS = (
    "cpu@0", "cpu@100", "cpu@200", "cpu@300",
    "cpu@400", "cpu@500", "cpu@600", "cpu@700",
)


def inject_psci_cpuidle(
    root: DTNode,
    alloc: PhandleAllocator,
    apss_off_param: int = PSCI_CPUIDLE_DEFAULT_APSS_PARAM,
) -> dict:
    """Inject Linux 5.15 PSCI cpuidle + hierarchical domain-idle-states."""
    if not (0 <= apss_off_param <= 0xFFFFFFFF):
        raise ValueError(f"apss_off_param out of u32 range: {apss_off_param:#x}")
    if root.get("/idle-states") is not None:
        raise ValueError("base DTB already contains /idle-states")
    cpus = root.get("/cpus")
    if cpus is None:
        raise ValueError("base DTB missing /cpus node")
    psci = root.get("/psci")
    if psci is None:
        raise ValueError("base DTB missing /psci node")
    if psci.props.get("compatible") != '"arm,psci-1.0"' or psci.props.get("method") != '"smc"':
        raise ValueError("unexpected /psci compatible/method for SM8250 PSCI cpuidle")

    cpu_nodes: list[DTNode] = []
    for cname in PSCI_CPUIDLE_CPUS:
        cnode = cpus.children.get(cname)
        if cnode is None:
            raise ValueError(f"base DTB missing /cpus/{cname}")
        if cnode.props.get("enable-method") != '"psci"':
            raise ValueError(f"/cpus/{cname} does not use enable-method = psci")
        if "cpu-idle-states" in cnode.props or "power-domains" in cnode.props:
            raise ValueError(f"/cpus/{cname} already defines cpuidle/power-domains")
        cpu_nodes.append(cnode)

    ph_silver = alloc.alloc("psci_silver_c4")
    ph_gold = alloc.alloc("psci_gold_c4")
    ph_apss = alloc.alloc("psci_cluster_e3")
    ph_cluster_pd = alloc.alloc("psci_cluster_pd")
    ph_cpu_pds = [alloc.alloc(f"psci_cpu_pd{i}") for i in range(8)]

    idle_states = DTNode("idle-states")
    idle_states.props["entry-method"] = '"psci"'
    specs = (
        ("silver-c4", '"arm,idle-state"', '"rail-pc"', 360, 531, 3934, 0x40000004, True, ph_silver),
        ("gold-c4", '"arm,idle-state"', '"rail-pc"', 702, 1061, 4488, 0x40000004, True, ph_gold),
        ("cluster-e3", '"domain-idle-state"', '"llcc-off"', 3263, 6562, 9987, apss_off_param, False, ph_apss),
    )
    for name, compat, st_name, ent, ext, min_r, param, lts, ph in specs:
        node = DTNode(name)
        node.props["compatible"] = compat
        node.props["idle-state-name"] = st_name
        node.props["entry-latency-us"] = f"<{ent}>"
        node.props["exit-latency-us"] = f"<{ext}>"
        node.props["min-residency-us"] = f"<{min_r}>"
        node.props["arm,psci-suspend-param"] = f"<0x{param:x}>"
        if lts:
            node.props["local-timer-stop"] = None
        node.props["phandle"] = f"<0x{ph:x}>"
        idle_states.children[name] = node
    root.children["idle-states"] = idle_states

    for idx, cnode in enumerate(cpu_nodes):
        idle_ph = ph_silver if idx < 4 else ph_gold
        cnode.props["cpu-idle-states"] = f"<0x{idle_ph:x}>"
        cnode.props["power-domains"] = f"<0x{ph_cpu_pds[idx]:x}>"
        cnode.props["power-domain-names"] = '"psci"'
        cnode.props.setdefault("#cooling-cells", "<0x02>")
        pd = DTNode(f"cpu-pd{idx}")
        pd.props["#power-domain-cells"] = "<0x00>"
        pd.props["power-domains"] = f"<0x{ph_cluster_pd:x}>"
        pd.props["phandle"] = f"<0x{ph_cpu_pds[idx]:x}>"
        psci.children[f"cpu-pd{idx}"] = pd

    cluster_pd = DTNode("cluster-pd")
    cluster_pd.props["#power-domain-cells"] = "<0x00>"
    cluster_pd.props["domain-idle-states"] = f"<0x{ph_apss:x}>"
    cluster_pd.props["phandle"] = f"<0x{ph_cluster_pd:x}>"
    psci.children["cluster-pd"] = cluster_pd

    return {
        "enabled": True,
        "apss_off_param": f"0x{apss_off_param:08x}",
        "phandles": {
            "silver_c4": hex(ph_silver),
            "gold_c4": hex(ph_gold),
            "cluster_e3": hex(ph_apss),
            "cluster_pd": hex(ph_cluster_pd),
            "cpu_pds": [hex(p) for p in ph_cpu_pds],
        },
    }

def gate_migrated_dt(root: DTNode, expect_psci_cpuidle: bool = False) -> None:
    """Fail the build if any migrated RPMh drv@N lacks channel@0.

    The 5.15 rpmh-rsc driver derives channels/TCSes exclusively from
    drv@N/channel@* children with a 10-cell qcom,tcs-config. The flat
    4.19 property on the rsc node is ignored, leaving num_channels=0:
    ACTIVE_ONLY votes then fail (-EBUSY) or block forever, which
    silently kills rpmh clocks/regulators and ICC keepalive votes.
    """
    for rsc_path, drv_name in (("/soc/rsc@18200000", "drv@2"),
                               ("/soc/rsc@af20000", "drv@0")):
        rsc = root.get(rsc_path)
        if rsc is None:
            continue
        drv = rsc.children.get(drv_name)
        if drv is None:
            raise SystemExit(f"GATE FAIL: {rsc_path}/{drv_name} missing")
        chan = drv.children.get("channel@0")
        if chan is None:
            raise SystemExit(
                f"GATE FAIL: {rsc_path}/{drv_name} has no channel@0")
        raw = chan.props.get("qcom,tcs-config", "")
        cells = parse_u32_cells(raw) if raw else []
        if len(cells) != 10:
            raise SystemExit(
                f"GATE FAIL: {rsc_path}/{drv_name}/channel@0 "
                f"qcom,tcs-config has {len(cells)} cells, expected 10")

    # Likewise, sde_power_reg_bus_parse requires the flat 8-cell
    # qcom,sde-reg-bus,vectors-KBps on the mdss node; 4.19 keeps the
    # vectors only in the child's qcom,msm-bus,vectors-KBps rows.
    mdp = root.get("/soc/qcom,mdss_mdp@ae00000")
    if mdp is not None:
        raw = mdp.props.get("qcom,sde-reg-bus,vectors-KBps", "")
        cells = parse_u32_cells(raw) if raw else []
        if len(cells) != 8:
            raise SystemExit(
                f"GATE FAIL: mdss_mdp qcom,sde-reg-bus,vectors-KBps "
                f"has {len(cells)} cells, expected 8")
        hbb_raw = mdp.props.get("qcom,sde-highest-bank-bit", "")
        if hbb_raw:
            hbb_cells = parse_u32_cells(hbb_raw) or []
            if len(hbb_cells) < 2 or len(hbb_cells) % 2 != 0:
                raise SystemExit(
                    f"GATE FAIL: mdss_mdp qcom,sde-highest-bank-bit "
                    f"has {len(hbb_cells)} cells, expected even (ddr_type, bank_bit) pairs")
            def _resolve_hbb(ddr_type: int) -> int:
                val = 0x02
                for idx in range(0, len(hbb_cells), 2):
                    if hbb_cells[idx] == 0 or hbb_cells[idx] == ddr_type:
                        val = hbb_cells[idx + 1]
                return val
            if _resolve_hbb(0x07) != 0x02 or _resolve_hbb(0x08) != 0x03:
                raise SystemExit(
                    f"GATE FAIL: mdss_mdp qcom,sde-highest-bank-bit={hbb_raw} "
                    f"resolves LPDDR4X={_resolve_hbb(0x07)} LPDDR5={_resolve_hbb(0x08)} "
                    "(expected 2 and 3)")
        unsec_cb = mdp.children.get("qcom,smmu_sde_unsec_cb")
        if unsec_cb is not None:
            sp = parse_u32_cells(unsec_cb.props.get("qcom,mdp-only-splash-memory") or "")
            if not sp or len(sp) != 1:
                raise SystemExit(
                    "GATE FAIL: qcom,smmu_sde_unsec_cb qcom,mdp-only-splash-memory "
                    "must be a 1-cell phandle to cont_splash_region")

    # USB QMP PHY 5.15 contracts: all init-seq must be even 2-cell pairs without
    # 0xffffffff sentinel, and reg-offset count must be <= USB3_PHY_REG_MAX (14).
    gcc = root.get("/soc/qcom,gcc@100000")
    gcc_ph = parse_u32_cells(gcc.props.get("phandle", ""))[0] if gcc else None
    for path, node in root.walk():
        if "qcom,qmp-phy-init-seq" in node.props and node.props["qcom,qmp-phy-init-seq"]:
            ic = parse_u32_cells(node.props["qcom,qmp-phy-init-seq"]) or []
            if len(ic) == 0 or len(ic) % 2 != 0:
                raise SystemExit(
                    f"GATE FAIL: {path} qcom,qmp-phy-init-seq has {len(ic)} cells (expected even)")
            if 0xffffffff in ic:
                raise SystemExit(
                    f"GATE FAIL: {path} qcom,qmp-phy-init-seq contains 0xffffffff sentinel")
        if "qcom,qmp-phy-reg-offset" in node.props and node.props["qcom,qmp-phy-reg-offset"]:
            ro = parse_u32_cells(node.props["qcom,qmp-phy-reg-offset"]) or []
            if len(ro) > 14:
                raise SystemExit(
                    f"GATE FAIL: {path} qcom,qmp-phy-reg-offset has {len(ro)} cells (> 14)")

    ssphy = root.get("/soc/ssphy@88e8000")
    if ssphy is not None and gcc_ph is not None:
        sc = parse_u32_cells(ssphy.props.get("clocks", "")) or []
        for idx in range(len(sc) - 1):
            if sc[idx] == gcc_ph and sc[idx + 1] == 0x01:
                raise SystemExit(
                    "GATE FAIL: ssphy@88e8000 clocks still references 4.19 <&gcc 1>")

    kgsl = root.get("/soc/qcom,kgsl-3d0@3d00000")
    if kgsl is not None:
        if "l3_vote" in (kgsl.props.get("clock-names") or ""):
            raise SystemExit("GATE FAIL: kgsl-3d0 still has 4.19 l3_vote clock")
        if "qcom,bus-table-ddr" not in kgsl.props:
            raise SystemExit("GATE FAIL: kgsl-3d0 missing qcom,bus-table-ddr")
        if "nvmem-cells" in kgsl.props:
            raise SystemExit("GATE FAIL: kgsl-3d0 still has nvmem-cells (R12)")
        bins = kgsl.children.get("qcom,gpu-pwrlevel-bins")
        if bins is not None:
            for bname, bnode in bins.children.items():
                if not bname.startswith("qcom,gpu-pwrlevels-"):
                    continue
                for lname, lv in bnode.children.items():
                    fc = parse_u32_cells(lv.props.get("qcom,gpu-freq") or "")
                    if fc and fc[0] > 0:
                        if "qcom,level" not in lv.props:
                            raise SystemExit(f"GATE FAIL: {bname}/{lname} missing qcom,level")
                        lv_cells = parse_u32_cells(lv.props["qcom,level"] or "")
                        if not lv_cells or lv_cells[0] not in VALID_RPMH_GPU_CORNERS:
                            raise SystemExit(
                                f"GATE FAIL: {bname}/{lname} invalid RPMh qcom,level={lv.props['qcom,level']}"
                            )
                        if "qcom,bus-freq" not in lv.props:
                            raise SystemExit(f"GATE FAIL: {bname}/{lname} missing qcom,bus-freq")

    kgsl_iommu = root.get("/soc/qcom,kgsl-iommu@3da0000")
    if kgsl_iommu is not None and "vddcx-supply" not in kgsl_iommu.props:
        raise SystemExit("GATE FAIL: qcom,kgsl-iommu@3da0000 missing vddcx-supply")

    apr_gate = root.get("/soc/qcom,glink/adsp/qcom,apr_tal_rpmsg")
    if apr_gate is not None:
        for req_svc in ("apr-service@3", "apr-service@4", "apr-service@7", "apr-service@8", "apr-service@d"):
            if req_svc not in apr_gate.children:
                raise SystemExit(f"GATE FAIL: qcom,apr_tal_rpmsg missing {req_svc} (R13)")

    gmu = root.get("/soc/qcom,gmu@3d6a000")
    if gmu is not None:
        if gmu.props.get("qcom,iommu-dma") != '"disabled"':
            raise SystemExit("GATE FAIL: gmu@3d6a000 missing qcom,iommu-dma = disabled")
        if "mboxes" in gmu.props:
            raise SystemExit("GATE FAIL: gmu@3d6a000 still has 4.19 aop mboxes")

    # Fastmap / SMMU readiness gate: qcom_iommu_util.ko binds "qcom,iommu-dma"
    # with memory-region pointing to /reserved-memory/linux,cma; without it
    # qcom_dma_iommu_is_ready() stays false and arm-smmu defers (-517) forever.
    ssusb_gate = root.get("/soc/ssusb@a600000")
    if ssusb_gate is not None and "qcom,msm-probe-core-init" not in ssusb_gate.props:
        raise SystemExit(
            "GATE FAIL: ssusb@a600000 missing qcom,msm-probe-core-init "
            "(dwc3 OTG state machine would never populate dwc3@a600000)")

    dwc3_gate = root.get("/soc/ssusb@a600000/dwc3@a600000")
    if (dwc3_gate is not None
            and dwc3_gate.props.get("dr_mode") == '"otg"'
            and "usb-role-switch" not in dwc3_gate.props):
        raise SystemExit(
            "GATE FAIL: dwc3@a600000 has dr_mode = otg without usb-role-switch "
            "(dwc3 core >= 3.30a forces gadget mode and dwc3-msm crashes on OTG host)")

    dma_dev = root.get("/soc/dma_dev")
    if dma_dev is None or dma_dev.props.get("compatible") != '"qcom,iommu-dma"':
        raise SystemExit("GATE FAIL: /soc/dma_dev must have compatible = qcom,iommu-dma")
    dma_mr = parse_u32_cells(dma_dev.props.get("memory-region") or "")
    cma_node = root.get("/reserved-memory/linux,cma")
    cma_ph = parse_u32_cells(cma_node.props.get("phandle") or "") if cma_node else []
    if not dma_mr or len(dma_mr) != 1 or not cma_ph or dma_mr[0] != cma_ph[0]:
        raise SystemExit("GATE FAIL: /soc/dma_dev memory-region must point to /reserved-memory/linux,cma")

    shmbridge = root.get("/firmware/qtee_shmbridge")
    if shmbridge is None or shmbridge.props.get("compatible") != '"qcom,tee-shared-memory-bridge"':
        raise SystemExit(
            "GATE FAIL: /firmware/qtee_shmbridge must have compatible = qcom,tee-shared-memory-bridge"
        )
    status = shmbridge.props.get("status")
    if status not in (None, '"okay"', '"ok"'):
        raise SystemExit(
            "GATE FAIL: /firmware/qtee_shmbridge is not available "
            f"(status={status!r})"
        )
    if "qcom,skip-mem-protection" not in shmbridge.props:
        raise SystemExit(
            "GATE FAIL: /firmware/qtee_shmbridge missing qcom,skip-mem-protection"
        )

    cam_smmu = root.get("/soc/qcom,cam_smmu")
    if cam_smmu is not None and "simple-bus" not in (cam_smmu.props.get("compatible") or ""):
        raise SystemExit("GATE FAIL: /soc/qcom,cam_smmu missing simple-bus compatible")

    cam_a5 = root.get("/soc/qcom,a5@ac00000")
    if cam_a5 is not None and cam_a5.props.get("compatible") != '"qcom,cam-icp_v1"':
        raise SystemExit("GATE FAIL: /soc/qcom,a5@ac00000 must have compatible = qcom,cam-icp_v1")

    dcvs = root.get("/soc/qcom,dcvs")
    if dcvs is not None:
        if root.get("/soc/qcom,pmu") is None:
            raise SystemExit("GATE FAIL: /soc/qcom,dcvs requires /soc/qcom,pmu")
        memlat = root.get("/soc/qcom,memlat")
        if memlat is None:
            raise SystemExit("GATE FAIL: /soc/qcom,dcvs requires /soc/qcom,memlat")
        for hw_name in ("l3", "ddr", "llcc", "ddrqos"):
            hw = dcvs.children.get(hw_name)
            if hw is None or "sp" not in hw.children:
                raise SystemExit(f"GATE FAIL: /soc/qcom,dcvs/{hw_name}/sp missing")
            if hw_name not in memlat.children:
                raise SystemExit(f"GATE FAIL: /soc/qcom,memlat/{hw_name} missing")
        bw4 = root.get("/soc/qcom,cpu-cpu-llcc-bwmon@90b6400")
        if bw4 is not None:
            if bw4.props.get("compatible") != '"qcom,bwmon4"' or bw4.props.get("qcom,target-dev") != dcvs.children["llcc"].props.get("phandle"):
                raise SystemExit("GATE FAIL: bwmon@90b6400 not migrated to qcom,bwmon4 -> dcvs/llcc")
        bw5 = root.get("/soc/qcom,cpu-llcc-ddr-bwmon@9091000")
        if bw5 is not None:
            if bw5.props.get("compatible") != '"qcom,bwmon5"' or bw5.props.get("qcom,target-dev") != dcvs.children["ddr"].props.get("phandle"):
                raise SystemExit("GATE FAIL: bwmon@9091000 not migrated to qcom,bwmon5 -> dcvs/ddr")
        ddr_tbl = root.get("/soc/ddr-freq-table")
        if ddr_tbl is not None and ddr_tbl.children:
            for cname, want_type in (("ddr4-tbl", 7), ("ddr5-tbl", 8)):
                cnode = ddr_tbl.children.get(cname)
                dtype = parse_u32_cells(cnode.props.get("qcom,ddr-type") or "") if cnode else None
                if cnode is None or dtype != [want_type]:
                    raise SystemExit(f"GATE FAIL: /soc/ddr-freq-table/{cname} missing qcom,ddr-type=<{want_type}>")

    for pcie_path in (
        "/soc/qcom,pcie@1c00000",
        "/soc/qcom,pcie@1c08000",
        "/soc/qcom,pcie@1c10000",
    ):
        pcie_gate = root.get(pcie_path)
        if pcie_gate is not None and "qcom,bw-scale" in pcie_gate.props:
            bw_cells = parse_u32_cells(pcie_gate.props["qcom,bw-scale"] or "")
            if bw_cells is None or len(bw_cells) != 9:
                raise SystemExit(
                    f"GATE FAIL: {pcie_path} qcom,bw-scale must be 9-cell 5.15 3-tuples, "
                    f"got {pcie_gate.props['qcom,bw-scale']!r}"
                )
            cx_lvl = parse_u32_cells(pcie_gate.props.get("qcom,vreg-cx-voltage-level") or "")
            cx_max_v = cx_lvl[0] if cx_lvl else 0xFFFF
            for gen_idx in range(3):
                cx_min = bw_cells[gen_idx * 3]
                if cx_min > cx_max_v:
                    raise SystemExit(
                        f"GATE FAIL: {pcie_path} qcom,bw-scale[{gen_idx}].cx_vreg_min "
                        f"({cx_min:#x}) > vreg-cx max_v ({cx_max_v:#x})"
                    )
        if pcie_path == "/soc/qcom,pcie@1c00000" and pcie_gate is not None and "qcom,drv-name" in pcie_gate.props:
            sup_cells = parse_u32_cells(pcie_gate.props.get("clock-suppressible") or "")
            expected_sup = [0, 0, 0, 0, 0, 0, 1, 0, 1, 1, 1]
            if sup_cells != expected_sup:
                raise SystemExit(
                    f"GATE FAIL: {pcie_path} clock-suppressible must match SM8250 4.19 "
                    f"{expected_sup}, got {pcie_gate.props.get('clock-suppressible')!r}"
                )

    cnss_gate = root.get("/soc/qcom,cnss-qca6390@b0000000")
    if cnss_gate is not None and "qcom,msm-bus,vectors-KBps" in cnss_gate.props:
        a2 = root.get("/soc/interconnect@1700000")
        icc = parse_u32_cells(cnss_gate.props.get("interconnects") or "")
        cfg = parse_u32_cells(cnss_gate.props.get("qcom,bus-bw-cfg") or "")
        cnt = parse_u32_cells(cnss_gate.props.get("qcom,bus-bw-cfg-count") or "")
        if (a2 is None or a2.props.get("compatible") != '"qcom,kona-aggre2_noc"' or
                not icc or len(icc) != 4 or icc[1] != 0x26 or icc[3] != 0x200 or
                icc[0] != (parse_u32_cells(a2.props.get("phandle") or "") or [None])[0] or
                cnss_gate.props.get("qcom,icc-path-count") != "<0x01>" or
                not cnt or not cfg or len(cfg) != cnt[0] * 2):
            raise SystemExit(
                "GATE FAIL: QCA6390 cnss must vote aggre2_noc MASTER_PCIE_0 -> mc_virt "
                "SLAVE_EBI1 with a 1-path qcom,bus-bw-cfg table"
            )

    if expect_psci_cpuidle:
        idle = root.get("/idle-states")
        psci = root.get("/psci")
        cpus = root.get("/cpus")
        if idle is None or psci is None or cpus is None:
            raise SystemExit("GATE FAIL: PSCI cpuidle requires /idle-states, /psci and /cpus")
        for sname in ("silver-c4", "gold-c4", "cluster-e3"):
            if sname not in idle.children:
                raise SystemExit(f"GATE FAIL: /idle-states/{sname} missing")
        if "cluster-pd" not in psci.children:
            raise SystemExit("GATE FAIL: /psci/cluster-pd missing")
        for idx, cname in enumerate(PSCI_CPUIDLE_CPUS):
            if f"cpu-pd{idx}" not in psci.children:
                raise SystemExit(f"GATE FAIL: /psci/cpu-pd{idx} missing")
            cnode = cpus.children.get(cname)
            if (cnode is None or "cpu-idle-states" not in cnode.props
                    or cnode.props.get("power-domain-names") != '"psci"'):
                raise SystemExit(f"GATE FAIL: /cpus/{cname} missing PSCI cpuidle bindings")


def find_tool(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    raise SystemExit(f"Required tool '{name}' not found in PATH")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--board", required=True, choices=("findx3", "kebab"))
    ap.add_argument("--stock-summary", required=True, type=Path)
    ap.add_argument("--in-dtb", type=Path, help="defaults to selected DTB beside the summary")
    ap.add_argument("--stock-dtbo", type=Path, help="defaults to selected overlay beside the summary")
    ap.add_argument("--out-dtb", required=True, type=Path)
    ap.add_argument("--report", type=Path)
    ap.add_argument("--dtc", type=str)
    ap.add_argument("--fdtoverlay", type=str)
    ap.add_argument("--disable-gpu-coresight", action="store_true",
                    help="kebab only: disable GPU TPDM and funnel (requires --kernel-config)")
    ap.add_argument("--kernel-config", type=Path, help="generated kernel .config for GPU CoreSight isolation")
    ap.add_argument(
        "--enable-psci-cpuidle",
        action="store_true",
        help="opt-in Linux 5.15 PSCI cpuidle + hierarchical domain-idle-states",
    )
    ap.add_argument(
        "--cpuidle-apss-param",
        type=str,
        default=None,
        help="override cluster-e3 arm,psci-suspend-param (requires --enable-psci-cpuidle)",
    )
    args = ap.parse_args()
    if args.disable_gpu_coresight != (args.kernel_config is not None):
        ap.error("--disable-gpu-coresight and --kernel-config must be supplied together")
    if args.disable_gpu_coresight:
        check_gpu_coresight_config(args.board, args.kernel_config)
    if args.cpuidle_apss_param is not None and not args.enable_psci_cpuidle:
        ap.error("--cpuidle-apss-param requires --enable-psci-cpuidle")
    cpuidle_apss_param = (
        int(args.cpuidle_apss_param, 0)
        if args.cpuidle_apss_param is not None
        else PSCI_CPUIDLE_DEFAULT_APSS_PARAM
    )

    profile = profile_for(args.board)
    validate_environment(args.board, profile)
    summary, _ = validate_stock_summary(args.stock_summary, args.board)
    stock_dir = args.stock_summary.parent
    in_dtb = args.in_dtb or stock_dir / "dtb.{}.dtb".format(summary["dtb"]["index"])
    stock_dtbo = args.stock_dtbo or stock_dir / "dtbo.{}.dtbo".format(summary["dtbo"]["index"])
    for label, path, identity in (
        ("selected DTB", in_dtb, summary["dtb"]),
        ("selected DTBO", stock_dtbo, summary["dtbo"]),
    ):
        if path.is_symlink() or not path.is_file():
            raise SystemExit("GATE FAIL: {} is missing or is a symlink: {}".format(label, path))
        if path.stat().st_size != identity["size"] or sha256_file(path) != identity["sha256"]:
            raise SystemExit("GATE FAIL: {} does not match the pinned stock summary".format(label))
    if args.out_dtb.suffix != ".dtb":
        raise SystemExit("GATE FAIL: --out-dtb must use the .dtb suffix")
    protected_paths = {
        args.stock_summary.resolve(),
        in_dtb.resolve(),
        stock_dtbo.resolve(),
    }
    if args.kernel_config:
        config_path = args.kernel_config.resolve()
        if config_path in {args.out_dtb.with_suffix(".dts").resolve(),
                           args.out_dtb.with_suffix(".merged.dtb").resolve()}:
            raise SystemExit("GATE FAIL: DT output aliases kernel config")
        protected_paths.add(config_path)
    if args.out_dtb.resolve() in protected_paths:
        raise SystemExit("GATE FAIL: output DTB path aliases a stock input")
    if args.report is not None:
        if args.report.is_symlink():
            raise SystemExit("GATE FAIL: report path must not be a symlink")
        if args.report.resolve() in protected_paths | {args.out_dtb.resolve()}:
            raise SystemExit("GATE FAIL: report path aliases a stock input or migrated DTB")

    dtc = args.dtc or find_tool("dtc")
    raw_dts = subprocess.check_output(
        [dtc, "-I", "dtb", "-O", "dts", str(in_dtb)],
        stderr=subprocess.DEVNULL,
        text=True,
    )
    require_dts_identity(
        parse_dts_metadata(raw_dts), profile["stock"]["dtb"]["metadata"], "selected DTB"
    )
    root = parse_dts(raw_dts)
    used_phandles = collect_phandles(root)

    dtbo_root = None
    if stock_dtbo:
        dtbo_dts = subprocess.check_output(
            [dtc, "-I", "dtb", "-O", "dts", str(stock_dtbo)],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        require_dts_identity(
            parse_dts_metadata(dtbo_dts), profile["stock"]["dtbo"]["metadata"], "selected DTBO"
        )
        dtbo_root = parse_dts(dtbo_dts)
        used_phandles |= collect_phandles(dtbo_root)

    raw_map = json.loads(GCC_MAP_PATH.read_text())
    gcc_map = {int(k): int(v["new_id"]) for k, v in raw_map.items()}
    # GCC_DISP_AHB_CLK (kona id 24) is an always-on hardware clock that
    # the 5.15 gcc-sm8250 driver intentionally does not register (hole
    # at index 23), so clk_get() by consumers fails with -ENOENT and
    # sde_power_resource_init aborts the MDSS probe. Map it to its
    # sibling GCC_DISP_HF_AXI_CLK (sm8250 id 24), as boot52 does; the
    # dispcc node's cfg_ahb_clk is explicitly re-set to 0x17 in R01.
    gcc_map[24] = 24

    alloc = PhandleAllocator(used_phandles)
    report = migrate_tree(root, alloc, gcc_map)
    if args.disable_gpu_coresight:
        report["gpu_coresight_disabled"] = disable_gpu_coresight(root)
        report["kernel_config_sha256"] = sha256_file(args.kernel_config)
    report["adc_disabled"] = disable_invalid_adc_channels(root, dtbo_root)
    report["unbound_sync_state_disabled"] = disable_unbound_sync_state_nodes(root, dtbo_root)
    report["s6e3hc3_global_hbm_injected"] = inject_s6e3hc3_global_hbm(root, dtbo_root)
    if dtbo_root is not None and "oplus,project-id" not in root.props:
        proj_prop = dtbo_root.props.get("oplus,project-id") or dtbo_root.props.get("oplus,dtsi_no")
        if proj_prop:
            root.props["oplus,project-id"] = proj_prop
            report["project_id_injected"] = proj_prop
    if args.enable_psci_cpuidle:
        report["psci_cpuidle"] = inject_psci_cpuidle(root, alloc, apss_off_param=cpuidle_apss_param)
        report["allocated_phandles"] = {k: hex(v) for k, v in alloc.allocated.items()}
    else:
        report["psci_cpuidle"] = {"enabled": False}
    gate_migrated_dt(root, expect_psci_cpuidle=args.enable_psci_cpuidle)

    args.out_dtb.parent.mkdir(parents=True, exist_ok=True)
    out_dts = args.out_dtb.with_suffix(".dts")
    out_dts.write_text(serialize_dts(root))

    subprocess.run(
        [dtc, "-@", "-I", "dts", "-O", "dtb", "-o", str(args.out_dtb), str(out_dts)],
        check=True,
        stderr=subprocess.DEVNULL,
    )

    report["out_dtb"] = str(args.out_dtb)
    report["out_dtb_size"] = args.out_dtb.stat().st_size

    if stock_dtbo:
        fdtoverlay = args.fdtoverlay or find_tool("fdtoverlay")
        merged = args.out_dtb.with_name(args.out_dtb.stem + ".merged.dtb")
        subprocess.run(
            [fdtoverlay, "-i", str(args.out_dtb), "-o", str(merged), str(stock_dtbo)],
            check=True,
        )
        report["fdtoverlay_check"] = "PASS"
        report["merged_dtb_size"] = merged.stat().st_size

        # The merged tree is the one consumed after ABL applies stock DTBO.
        # Always run the complete structural gate here, even when this
        # migration did not need one of the specialised post-overlay checks.
        merged_root = parse_dts(
            subprocess.check_output(
                [dtc, "-I", "dtb", "-O", "dts", str(merged)],
                stderr=subprocess.DEVNULL,
                text=True,
            )
        )
        gate_migrated_dt(merged_root, expect_psci_cpuidle=args.enable_psci_cpuidle)

        # The merged tree is what ABL actually hands to the kernel: verify the
        # disabled-channel stubs survived the stock DTBO merge, otherwise
        # vadc@3100 fails again with -EINVAL and USB stays dead.
        sync_rep = report.get("unbound_sync_state_disabled") or {}
        has_sync_rep = any(sync_rep.values())
        if (args.disable_gpu_coresight or report.get("adc_disabled")
                or report.get("s6e3hc3_global_hbm_injected") or has_sync_rep):
            if args.disable_gpu_coresight:
                check_gpu_coresight_nodes(merged_root, merged=True)
                report["gpu_coresight_merged_check"] = "PASS"
            if has_sync_rep:
                check_unbound_sync_state_merged(merged_root, sync_rep)
                report["unbound_sync_state_merged_check"] = "PASS"
            for entry in report.get("adc_disabled", []):
                path = entry.split(" reg=")[0]
                node = merged_root.get(path)
                if node is None:
                    raise SystemExit(
                        f"GATE FAIL: merged DT lost disabled stub {path}")
                if node.props.get("status") != '"disabled"':
                    raise SystemExit(
                        f"GATE FAIL: merged DT re-enabled {path} "
                        f"(status={node.props.get('status')!r})")
            for entry in report.get("s6e3hc3_global_hbm_injected", []):
                path = entry["path"]
                node = merged_root.get(path)
                if node is None:
                    raise SystemExit(f"GATE FAIL: merged DT lost S6E3HC3 panel node {path}")
                case_cells = parse_u32_cells(node.props.get("oplus,dsi-global-hbm-case-id") or "")
                norm_cells = parse_u32_cells(node.props.get("oplus,dsi-bl-normal-max-level") or "")
                max_cells = parse_u32_cells(node.props.get("qcom,mdss-dsi-bl-max-level") or "")
                if case_cells != [entry["global_hbm_case_id"]]:
                    raise SystemExit(
                        f"GATE FAIL: merged DT {path} lost oplus,dsi-global-hbm-case-id")
                if norm_cells != [entry["bl_normal_max"]]:
                    raise SystemExit(
                        f"GATE FAIL: merged DT {path} lost oplus,dsi-bl-normal-max-level")
                if max_cells != [S6E3HC3_BL_MAX_EXPECTED]:
                    raise SystemExit(
                        f"GATE FAIL: merged DT {path} missing bl-max=4095 after overlay")

    output_dts = subprocess.check_output(
        [dtc, "-I", "dtb", "-O", "dts", str(args.out_dtb)],
        stderr=subprocess.DEVNULL,
        text=True,
    )
    require_dts_identity(
        parse_dts_metadata(output_dts), profile["stock"]["dtb"]["metadata"], "migrated DTB"
    )
    report.update({
        "schema_version": 1,
        "target": args.board,
        "project_id": summary["project_id"],
        "ab_slots": summary["ab_slots"],
        "partition": summary["partition"],
        "stock_identity_sha256": summary["stock_identity_sha256"],
        "input_dtb_sha256": summary["dtb"]["sha256"],
        "input_dtbo_sha256": summary["dtbo"]["sha256"],
        "out_dtb_sha256": sha256_file(args.out_dtb),
        "out_dtb_metadata": parse_dts_metadata(output_dts),
    })

    if args.report:
        args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("error: {}".format(error), file=sys.stderr)
        sys.exit(2)
