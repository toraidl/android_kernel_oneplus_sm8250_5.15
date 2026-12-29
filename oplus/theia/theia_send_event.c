// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2022-2030 Oplus. All rights reserved.
 */

#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <linux/slab.h>
#include <linux/string.h>
#include "theia_kevent_kernel.h"
#include "theia_send_event.h"

struct theia_send_kevent {
	struct work_struct work;
	THEIA_EVENT_ID id;
	unsigned int log_info;
	char *extra_info;
};

#define EVENT_BUF_LEN 256
#define THEIA_SEND_EVENT_TAG "CriticalLog"
#define THEIA_SEND_EVENT_ID  "Theia"

void theia_send_event(THEIA_EVENT_ID id, unsigned int log_info,
		      pid_t pid, const char *extra_info)
{
	char event_buf[EVENT_BUF_LEN] = {0};

	pr_info("[theia_send_event]: send event:0x%x to theia native daemon\n", id);
	scnprintf(event_buf, EVENT_BUF_LEN, "event_id: %d. loginfo: %d. pid: %d. extrainfo: %s",
		  id, log_info, pid, extra_info ? extra_info : "null");

	SendTheiaKevent(THEIA_ATTR_TYPE_SEND_EVENT, THEIA_SEND_EVENT_TAG,
			THEIA_SEND_EVENT_ID, event_buf);
}
EXPORT_SYMBOL_GPL(theia_send_event);

static void theia_kevent_callback(struct work_struct *work)
{
	struct theia_send_kevent *kevent = container_of(work, struct theia_send_kevent, work);

	theia_send_event(kevent->id, kevent->log_info, 0, kevent->extra_info);
	kfree(kevent->extra_info);
	kfree(kevent);
}

int theia_send_event_atomic(THEIA_EVENT_ID id, unsigned int log_info, const char *extra_info)
{
	struct theia_send_kevent *kevent;

	kevent = kzalloc(sizeof(*kevent), GFP_ATOMIC);
	if (!kevent)
		return -ENOMEM;

	if (extra_info) {
		size_t len = strnlen(extra_info, EVENT_BUF_LEN - 1);

		kevent->extra_info = kmalloc(len + 1, GFP_ATOMIC);
		if (!kevent->extra_info) {
			kfree(kevent);
			return -ENOMEM;
		}
		memcpy(kevent->extra_info, extra_info, len);
		kevent->extra_info[len] = '\0';
	}

	kevent->id = id;
	kevent->log_info = log_info;
	INIT_WORK(&kevent->work, theia_kevent_callback);
	queue_work(system_freezable_wq, &kevent->work);
	return 0;
}
EXPORT_SYMBOL_GPL(theia_send_event_atomic);

void theia_send_event_init(void)
{
	pr_info("[theia_send_event]: init\n");
}

void theia_send_event_exit(void)
{
	flush_workqueue(system_freezable_wq);
	pr_info("[theia_send_event]: exit\n");
}
