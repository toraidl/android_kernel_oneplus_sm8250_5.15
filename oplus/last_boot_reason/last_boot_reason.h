/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2021, OPLUS Technologies Inc. All rights reserved.
 */
#ifndef __LAST_BOOT_REASON_H_
#define __LAST_BOOT_REASON_H_

#include <linux/sched.h>
#include <linux/sched/rt.h>
#include <linux/interrupt.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/kdev_t.h>
#include <linux/major.h>
#include <linux/reboot.h>
#include <linux/sysrq.h>
#include <linux/proc_fs.h>
#include <linux/nmi.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/delay.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/moduleparam.h>
#include <linux/blkdev.h>
#include <linux/uio.h>
#include <linux/version.h>
#include <linux/timekeeping.h>

void set_device_type_for_mmc(void);

#endif /* __LAST_BOOT_REASON_H_ */
