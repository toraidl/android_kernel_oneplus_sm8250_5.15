# SPDX-License-Identifier: GPL-2.0-only
# Top-level Qualcomm SM8250 (Kona) SoC DLKM external-module tree.
# Built against the shared GKI core (KDIR) without modifying core headers/ABI.

LLVM ?= 1
ARCH ?= arm64
CROSS_COMPILE ?= aarch64-linux-gnu-
EXTRA_SYMVERS ?=

ifeq ($(strip $(KDIR)),)
SM8250_BUILTIN_SOC := y
else ifneq ($(wildcard $(KDIR)/.config),)
SM8250_BUILTIN_SOC := $(if $(shell grep -qx 'CONFIG_SM8250_SOC_DRIVERS=y' "$(KDIR)/.config" && echo y),y,)
else
SM8250_BUILTIN_SOC := y
endif

ifeq ($(SM8250_BUILTIN_SOC),y)
DEFAULT_QCOM_SUBDIRS := spmi pci ipc_rproc misc
else
DEFAULT_QCOM_SUBDIRS := base clk icc spmi pci scm usb perf storage pinctrl ipc_rproc misc
endif

ifneq ($(strip $(QCOM_MODULES)),)
QCOM_SUBDIRS := $(strip $(QCOM_MODULES))
else
QCOM_SUBDIRS := $(strip $(DEFAULT_QCOM_SUBDIRS))
endif

ifeq ($(SM8250_BUILTIN_SOC),y)
DONOR_SYMVERS :=
else
DONOR_SYMVERS := $(wildcard $(CURDIR)/external_donor.symvers)
endif
EFFECTIVE_EXTRA_SYMVERS := $(strip $(EXTRA_SYMVERS) $(if $(filter $(DONOR_SYMVERS),$(EXTRA_SYMVERS)),,$(DONOR_SYMVERS)))

.PHONY: all clean print-subdirs $(QCOM_SUBDIRS)

print-subdirs:
	@echo "$(QCOM_SUBDIRS)"

all:
	@test -n "$(QCOM_SUBDIRS)" || { echo "error: no QCOM external modules selected" >&2; exit 2; }
	@test -n "$(strip $(KDIR))" || { echo "error: KDIR must name the verified core O= output" >&2; exit 2; }
	@test -n "$(strip $(CORE_SRC))" || { echo "error: CORE_SRC must name the matching kernel source tree" >&2; exit 2; }
	@test -n "$(strip $(OUT_MODS))" || { echo "error: OUT_MODS must name the artifact output directory" >&2; exit 2; }
	@mkdir -p "$(OUT_MODS)"
	@: > "$(OUT_MODS)/Module.symvers"
	@set -e; \
	acc_symvers="$(EFFECTIVE_EXTRA_SYMVERS)"; \
	for d in $(QCOM_SUBDIRS); do \
		test -d "$(CURDIR)/$$d" || { echo "error: unknown QCOM module subdir: $$d" >&2; exit 2; }; \
		$(MAKE) -C "$(CORE_SRC)" O="$(KDIR)" M="$(CURDIR)/$$d" \
			ARCH=$(ARCH) LLVM=$(LLVM) LLVM_IAS=1 CROSS_COMPILE=$(CROSS_COMPILE) \
			KBUILD_EXTRA_SYMBOLS="$$acc_symvers" \
			modules; \
		found=0; \
		for ko in "$(CURDIR)/$$d"/*.ko; do \
			[ -s "$$ko" ] || continue; \
			cp -f "$$ko" "$(OUT_MODS)/"; \
			found=1; \
		done; \
		[ "$$found" -eq 1 ] || { echo "error: no .ko produced in $$d" >&2; exit 2; }; \
		test -f "$(CURDIR)/$$d/Module.symvers"; \
		if [ -s "$(CURDIR)/$$d/Module.symvers" ]; then \
			cat "$(CURDIR)/$$d/Module.symvers" >> "$(OUT_MODS)/Module.symvers"; \
			acc_symvers="$$acc_symvers $(CURDIR)/$$d/Module.symvers"; \
		fi; \
	done

clean:
	@for d in $(QCOM_SUBDIRS); do \
		$(MAKE) -C "$(CORE_SRC)" O="$(KDIR)" M="$(CURDIR)/$$d" \
			ARCH=$(ARCH) LLVM=$(LLVM) LLVM_IAS=1 CROSS_COMPILE=$(CROSS_COMPILE) clean; \
	done
