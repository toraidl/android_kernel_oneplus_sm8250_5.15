/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2022-2030 Oplus. All rights reserved.
 */
#ifndef _KEYEVENT_HANDLER_H_
#define _KEYEVENT_HANDLER_H_

#include <linux/notifier.h>
#include <linux/types.h>

struct keyevent_notifier_param {
	unsigned int keycode;
	int down;
};

int keyevent_register_notifier(struct notifier_block *nb, const unsigned int *events, const size_t nr);
int keyevent_unregister_notifier(struct notifier_block *nb, const unsigned int *events, const size_t nr);

#endif /* _KEYEVENT_HANDLER_H_ */
