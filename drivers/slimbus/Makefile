# SPDX-License-Identifier: GPL-2.0
#
# Makefile for kernel SLIMbus framework.
#
obj-$(CONFIG_SLIMBUS)			+= slimbus.o
slimbus-y				:= core.o messaging.o sched.o stream.o

#Controllers
obj-$(CONFIG_SLIM_QCOM_CTRL)		+= slim-qcom-ctrl.o
slim-qcom-ctrl-y			:= qcom-ctrl.o

obj-$(CONFIG_SLIM_QCOM_NGD_CTRL)	+= slim-qcom-ngd-ctrl.o
slim-qcom-ngd-ctrl-y			:= qcom-ngd-ctrl.o

ifeq ($(CONFIG_SM8250_SOC_DRIVERS),y)
LINUXINCLUDE := -I$(srctree)/qcom/include $(LINUXINCLUDE)
CFLAGS_qcom-ngd-ctrl.o += -DCONFIG_QCOM_PDR_HELPERS=1 -DCONFIG_QCOM_RPROC_COMMON=1
endif
