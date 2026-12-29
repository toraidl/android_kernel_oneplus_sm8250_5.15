# SPDX-License-Identifier: GPL-2.0-only
# Top-level OPLUS external-module build for the verified SM8250 5.15 core.
# KDIR is the shared core O= output; CORE_SRC is the matching source tree.

include $(CURDIR)/../OplusKernelEnvConfig.mk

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

DEFAULT_OPLUS_SUBDIRS :=
ifneq ($(SM8250_BUILTIN_SOC),y)
ifeq ($(OPLUS_FEATURE_KMSG_WB),yes)
DEFAULT_OPLUS_SUBDIRS += kmsg_wb
endif
endif

DEFAULT_OPLUS_SUBDIRS += smp2p_sleepstate

DEFAULT_OPLUS_SUBDIRS += sm8250_bt_wakeup_fix

DEFAULT_OPLUS_SUBDIRS += sm8250_pdc_wakeup

DEFAULT_OPLUS_SUBDIRS += rq_stats

DEFAULT_OPLUS_SUBDIRS += cdsp_boot

ifneq ($(SM8250_BUILTIN_SOC),y)
DEFAULT_OPLUS_SUBDIRS += reboot_mode

DEFAULT_OPLUS_SUBDIRS += boot_mode

DEFAULT_OPLUS_SUBDIRS += device_info
endif

DEFAULT_OPLUS_SUBDIRS += touchpanel_common

DEFAULT_OPLUS_SUBDIRS += hans

DEFAULT_OPLUS_SUBDIRS += cmdline_parser

DEFAULT_OPLUS_SUBDIRS += oplus_project

DEFAULT_OPLUS_SUBDIRS += fw_update

DEFAULT_OPLUS_SUBDIRS += horae_shell_temp

DEFAULT_OPLUS_SUBDIRS += mm_osvelte

DEFAULT_OPLUS_SUBDIRS += midas

DEFAULT_OPLUS_SUBDIRS += procs_load

DEFAULT_OPLUS_SUBDIRS += freqqos_monitor

DEFAULT_OPLUS_SUBDIRS += task_cpustats

DEFAULT_OPLUS_SUBDIRS += sched_assist

DEFAULT_OPLUS_SUBDIRS += sched_info

DEFAULT_OPLUS_SUBDIRS += task_load

DEFAULT_OPLUS_SUBDIRS += frame_boost

DEFAULT_OPLUS_SUBDIRS += walt_adapter

DEFAULT_OPLUS_SUBDIRS += ua_cpu_ioctl

DEFAULT_OPLUS_SUBDIRS += task_overload

DEFAULT_OPLUS_SUBDIRS += game_opt

DEFAULT_OPLUS_SUBDIRS += binder_strategy

DEFAULT_OPLUS_SUBDIRS += locking_strategy

DEFAULT_OPLUS_SUBDIRS += task_sched

DEFAULT_OPLUS_SUBDIRS += qos_sched

DEFAULT_OPLUS_SUBDIRS += kswapd_opt

DEFAULT_OPLUS_SUBDIRS += dynamic_readahead

DEFAULT_OPLUS_SUBDIRS += zram_opt

DEFAULT_OPLUS_SUBDIRS += memleak_detect

DEFAULT_OPLUS_SUBDIRS += sigkill_diagnosis

DEFAULT_OPLUS_SUBDIRS += init_watchdog

DEFAULT_OPLUS_SUBDIRS += data_module

DEFAULT_OPLUS_SUBDIRS += linkpower_module

DEFAULT_OPLUS_SUBDIRS += connectivity_sla

DEFAULT_OPLUS_SUBDIRS += connectivity_routerboost

DEFAULT_OPLUS_SUBDIRS += wificapcenter

DEFAULT_OPLUS_SUBDIRS += dns_hook

DEFAULT_OPLUS_SUBDIRS += score

DEFAULT_OPLUS_SUBDIRS += game_first

DEFAULT_OPLUS_SUBDIRS += vnet

DEFAULT_OPLUS_SUBDIRS += network_tuning

DEFAULT_OPLUS_SUBDIRS += apps_monitor

DEFAULT_OPLUS_SUBDIRS += qr_scan

DEFAULT_OPLUS_SUBDIRS += stats_calc

DEFAULT_OPLUS_SUBDIRS += crypto_zstdn

DEFAULT_OPLUS_SUBDIRS += kshrink_slabd

DEFAULT_OPLUS_SUBDIRS += mapped_protect

DEFAULT_OPLUS_SUBDIRS += kshrink_lruvecd

DEFAULT_OPLUS_SUBDIRS += pcppages_opt

DEFAULT_OPLUS_SUBDIRS += abort_mm_opt

DEFAULT_OPLUS_SUBDIRS += proactive_compact

DEFAULT_OPLUS_SUBDIRS += uxmem_opt

DEFAULT_OPLUS_SUBDIRS += look_around

DEFAULT_OPLUS_SUBDIRS += eas_opt

DEFAULT_OPLUS_SUBDIRS += oplus_omrg

DEFAULT_OPLUS_SUBDIRS += cpufreq_bouncing

DEFAULT_OPLUS_SUBDIRS += cpufreq_effiency

DEFAULT_OPLUS_SUBDIRS += cpufreq_health

DEFAULT_OPLUS_SUBDIRS += cpufreq_uag

DEFAULT_OPLUS_SUBDIRS += waker_identify

DEFAULT_OPLUS_SUBDIRS += fdleak_check

DEFAULT_OPLUS_SUBDIRS += freeze_debug

DEFAULT_OPLUS_SUBDIRS += stability_helper

DEFAULT_OPLUS_SUBDIRS += oplus_escape

DEFAULT_OPLUS_SUBDIRS += olc

DEFAULT_OPLUS_SUBDIRS += kernel_fb

DEFAULT_OPLUS_SUBDIRS += mm_kevent

DEFAULT_OPLUS_SUBDIRS += keyevent_handler

DEFAULT_OPLUS_SUBDIRS += dfr_ubt

DEFAULT_OPLUS_SUBDIRS += kp_freeze_detect

DEFAULT_OPLUS_SUBDIRS += last_boot_reason

DEFAULT_OPLUS_SUBDIRS += theia

DEFAULT_OPLUS_SUBDIRS += combkey_monitor

DEFAULT_OPLUS_SUBDIRS += hung_task_enh

DEFAULT_OPLUS_SUBDIRS += hung_task_enhance

DEFAULT_OPLUS_SUBDIRS += shutdown_detect

DEFAULT_OPLUS_SUBDIRS += msm_show_resume_irq

ifeq ($(OPLUS_FEATURE_HYBRIDSWAP),yes)
DEFAULT_OPLUS_SUBDIRS += hybridswap_zram
endif

ifneq ($(strip $(OPLUS_MODULES)),)
OPLUS_SUBDIRS := $(strip $(OPLUS_MODULES))
else
OPLUS_SUBDIRS := $(strip $(DEFAULT_OPLUS_SUBDIRS))
endif

.PHONY: all clean print-subdirs $(OPLUS_SUBDIRS)

print-subdirs:
	@echo "$(OPLUS_SUBDIRS)"

all:
	@test -n "$(OPLUS_SUBDIRS)" || { echo "error: no OPLUS external modules selected" >&2; exit 2; }
	@test -n "$(strip $(KDIR))" || { echo "error: KDIR must name the verified core O= output" >&2; exit 2; }
	@test -n "$(strip $(CORE_SRC))" || { echo "error: CORE_SRC must name the matching kernel source tree" >&2; exit 2; }
	@test -n "$(strip $(OUT_MODS))" || { echo "error: OUT_MODS must name the target-specific module artifact directory" >&2; exit 2; }
	@mkdir -p "$(OUT_MODS)"
	@: > "$(OUT_MODS)/Module.symvers"
	@set -e; \
	acc_symvers="$(strip $(EXTRA_SYMVERS))"; \
	for d in $(OPLUS_SUBDIRS); do \
		test -d "$(CURDIR)/$$d" || { echo "error: unknown OPLUS module subdir: $$d" >&2; exit 2; }; \
		$(MAKE) -C "$(CORE_SRC)" O="$(KDIR)" M="$(CURDIR)/$$d" \
			ARCH=$(ARCH) LLVM=$(LLVM) LLVM_IAS=1 CROSS_COMPILE=$(CROSS_COMPILE) \
			OPLUS_TARGET="$(OPLUS_TARGET)" \
			OPLUS_PROJECT_ID="$(OPLUS_PROJECT_ID)" \
			OPLUS_CAMERA_UAPI_PROFILE="$(OPLUS_CAMERA_UAPI_PROFILE)" \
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
			acc_symvers="$${acc_symvers:+$$acc_symvers }$(CURDIR)/$$d/Module.symvers"; \
		fi; \
	done

clean:
	@for d in $(OPLUS_SUBDIRS); do \
		$(MAKE) -C "$(CORE_SRC)" O="$(KDIR)" M="$(CURDIR)/$$d" \
			ARCH=$(ARCH) LLVM=$(LLVM) LLVM_IAS=1 CROSS_COMPILE=$(CROSS_COMPILE) clean; \
	done
