# SPDX-License-Identifier: GPL-2.0-only
#
# OplusKernelEnvConfig.mk — Unified SM8250 (Kona) 5.15 feature & target matrix
#
# Design invariant:
#   1. All SM8250 targets share ONE core GKI Image and ONE vmlinux.symvers
#      (CONFIG_CFI_CLANG=y, CONFIG_LTO_CLANG_THIN=y, CONFIG_MODVERSIONS=y).
#   2. OPLUS_FEATURE_* toggles select which loadable kernel modules (.ko) are
#      built and packaged for OPLUS_TARGET. Never fork core Image ABI per board.
#   3. Hardware differences inside shared modules are resolved at runtime via
#      Device Tree properties and oplus_project (get_project()).

OPLUS_TARGET ?= findx3

OPLUS_MK_ROOT := $(patsubst %/,%,$(dir $(lastword $(MAKEFILE_LIST))))
BOARD_DIR := $(OPLUS_MK_ROOT)/boards/$(OPLUS_TARGET)
ifeq ($(wildcard $(BOARD_DIR)/board.mk),)
$(error Unsupported OPLUS_TARGET='$(OPLUS_TARGET)': missing $(BOARD_DIR)/board.mk)
endif

# Load board-specific defaults first so command-line overrides still win.
include $(BOARD_DIR)/board.mk

# --- Global default feature toggles (override via board.mk or environment) ---
OPLUS_FEATURE_SELINUX_ENFORCING ?= yes
OPLUS_FEATURE_KSU               ?= no
OPLUS_FEATURE_KMSG_WB           ?= yes
OPLUS_FEATURE_HYBRIDSWAP        ?= yes

# Touch controller family
OPLUS_FEATURE_TOUCH_SYNA        ?= yes
OPLUS_FEATURE_TOUCH_SEC         ?= no

# Wired & wireless charging topology
OPLUS_FEATURE_CHG_2S_65W        ?= yes
OPLUS_FEATURE_CHG_1S_30W        ?= no
OPLUS_FEATURE_WIRELESS_CHG      ?= no

# Board peripherals
OPLUS_FEATURE_TRI_STATE_KEY     ?= no
OPLUS_FEATURE_PM8008            ?= no
OPLUS_FEATURE_PXLW_IRIS5        ?= no

# Board-specific camera UAPI profile and vendor runtime asset filenames
OPLUS_CAMERA_UAPI_PROFILE       ?= auto
OPLUS_VENDOR_INIT_RC            ?= init.sm8250-5.15.rc

# Export resolved variables for sub-makes and helper scripts
export OPLUS_TARGET OPLUS_PROJECT_ID OPLUS_BOARD_NAME
export OPLUS_AB_SLOTS OPLUS_DTB_IDX OPLUS_DTBO_IDX OPLUS_KMSG_WB_PART
export OPLUS_CAMERA_UAPI_PROFILE
export OPLUS_VENDOR_INIT_RC
export OPLUS_FEATURE_SELINUX_ENFORCING OPLUS_FEATURE_KSU OPLUS_FEATURE_KMSG_WB
export OPLUS_FEATURE_HYBRIDSWAP
export OPLUS_FEATURE_TOUCH_SYNA OPLUS_FEATURE_TOUCH_SEC
export OPLUS_FEATURE_CHG_2S_65W OPLUS_FEATURE_CHG_1S_30W OPLUS_FEATURE_WIRELESS_CHG
export OPLUS_FEATURE_TRI_STATE_KEY OPLUS_FEATURE_PM8008 OPLUS_FEATURE_PXLW_IRIS5
