/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2018-2020 Oplus. All rights reserved.
 */
#ifndef __HUNG_TASK_ENHANCE_H
#define __HUNG_TASK_ENHANCE_H

#include <linux/sched/clock.h>
#include <linux/signal.h>
#include <linux/sched.h>
#include <soc/oplus/boot/oplus_project.h>

#if IS_ENABLED(CONFIG_OPLUS_FEATURE_DEATH_HEALER)
extern char sysctl_hung_task_kill[];
extern int sysctl_hung_task_maxiowait_count;
#endif

void io_check_hung_detection(void *ignore, struct task_struct *t,
			     unsigned long timeout, bool *need_check);
void io_block_panic(void *ignore, void *extra);

#endif /* __HUNG_TASK_ENHANCE_H */
