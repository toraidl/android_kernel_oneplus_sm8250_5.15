// SPDX-License-Identifier: GPL-2.0-only
/*
 * Game-mode CPU latency QoS boost with delayed release for OPLUS touchscreen.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pm_qos.h>
#include <linux/workqueue.h>
#include <linux/jiffies.h>

#include "touchpanel_common.h"
#include "touchpanel_proc.h"

static bool game_qos_enable = true;
module_param(game_qos_enable, bool, 0644);
MODULE_PARM_DESC(game_qos_enable, "Enable CPU latency QoS boost during game-mode touch");

static unsigned int game_qos_latency_us = 400;
module_param(game_qos_latency_us, uint, 0644);
MODULE_PARM_DESC(game_qos_latency_us, "CPU latency QoS limit in microseconds during game-mode touch");

static unsigned int game_qos_hold_ms = 100;
module_param(game_qos_hold_ms, uint, 0644);
MODULE_PARM_DESC(game_qos_hold_ms, "Delayed release window in milliseconds after game-mode touch");

struct tp_game_qos {
	struct mutex lock;
	struct pm_qos_request req;
	struct delayed_work release_work;
	unsigned long last_extend;
	unsigned long deadline;
	bool initialized;
	bool active;
	bool closing;
};

static struct tp_game_qos g_tp_game_qos[TP_SUPPORT_MAX];

static void tp_game_qos_release_work_fn(struct work_struct *work)
{
	struct tp_game_qos *qos = container_of(to_delayed_work(work),
					       struct tp_game_qos, release_work);
	unsigned long now = jiffies;

	mutex_lock(&qos->lock);
	if (!qos->initialized || !qos->active) {
		mutex_unlock(&qos->lock);
		return;
	}
	if (!qos->closing && time_before(now, qos->deadline)) {
		mod_delayed_work(system_wq, &qos->release_work, qos->deadline - now);
		mutex_unlock(&qos->lock);
		return;
	}
	cpu_latency_qos_update_request(&qos->req, PM_QOS_DEFAULT_VALUE);
	WRITE_ONCE(qos->active, false);
	mutex_unlock(&qos->lock);
}

void tp_game_qos_init(struct touchpanel_data *ts)
{
	struct tp_game_qos *qos;

	if (!ts || ts->tp_index >= TP_SUPPORT_MAX)
		return;

	qos = &g_tp_game_qos[ts->tp_index];
	mutex_init(&qos->lock);
	INIT_DELAYED_WORK(&qos->release_work, tp_game_qos_release_work_fn);
	memset(&qos->req, 0, sizeof(qos->req));
	qos->last_extend = 0;
	qos->deadline = 0;
	qos->active = false;
	qos->closing = false;
	cpu_latency_qos_add_request(&qos->req, PM_QOS_DEFAULT_VALUE);
	smp_store_release(&qos->initialized, true);
}

void tp_game_qos_boost(struct touchpanel_data *ts)
{
	struct tp_game_qos *qos;
	unsigned long now, hold_jiffies, rearm_interval;

	if (!READ_ONCE(game_qos_enable) || !ts || ts->tp_index >= TP_SUPPORT_MAX)
		return;
	if (READ_ONCE(ts->is_suspended) || READ_ONCE(ts->noise_level) <= 0)
		return;

	qos = &g_tp_game_qos[ts->tp_index];
	if (!smp_load_acquire(&qos->initialized) || READ_ONCE(qos->closing))
		return;

	now = jiffies;
	hold_jiffies = msecs_to_jiffies(clamp_t(unsigned int,
						READ_ONCE(game_qos_hold_ms), 20, 500));
	rearm_interval = max(1UL, hold_jiffies / 4);

	if (READ_ONCE(qos->active) &&
	    time_before(now, READ_ONCE(qos->last_extend) + rearm_interval))
		return;

	mutex_lock(&qos->lock);
	if (!qos->initialized || qos->closing ||
	    READ_ONCE(ts->is_suspended) || READ_ONCE(ts->noise_level) <= 0) {
		mutex_unlock(&qos->lock);
		return;
	}

	if (!qos->active) {
		s32 latency_us = clamp_t(s32, READ_ONCE(game_qos_latency_us), 0, 1000);

		cpu_latency_qos_update_request(&qos->req, latency_us);
		WRITE_ONCE(qos->active, true);
	}
	WRITE_ONCE(qos->last_extend, now);
	WRITE_ONCE(qos->deadline, now + hold_jiffies);
	mod_delayed_work(system_wq, &qos->release_work, hold_jiffies);
	mutex_unlock(&qos->lock);
}

void tp_game_qos_release(struct touchpanel_data *ts)
{
	struct tp_game_qos *qos;

	if (!ts || ts->tp_index >= TP_SUPPORT_MAX)
		return;

	qos = &g_tp_game_qos[ts->tp_index];
	if (!smp_load_acquire(&qos->initialized))
		return;

	mutex_lock(&qos->lock);
	if (qos->initialized && qos->active) {
		cpu_latency_qos_update_request(&qos->req, PM_QOS_DEFAULT_VALUE);
		WRITE_ONCE(qos->active, false);
	}
	mutex_unlock(&qos->lock);
	cancel_delayed_work_sync(&qos->release_work);
}

void tp_game_qos_deinit(struct touchpanel_data *ts)
{
	struct tp_game_qos *qos;

	if (!ts || ts->tp_index >= TP_SUPPORT_MAX)
		return;

	qos = &g_tp_game_qos[ts->tp_index];
	if (!smp_load_acquire(&qos->initialized))
		return;

	mutex_lock(&qos->lock);
	WRITE_ONCE(qos->closing, true);
	if (qos->active) {
		cpu_latency_qos_update_request(&qos->req, PM_QOS_DEFAULT_VALUE);
		WRITE_ONCE(qos->active, false);
	}
	mutex_unlock(&qos->lock);

	cancel_delayed_work_sync(&qos->release_work);

	mutex_lock(&qos->lock);
	if (cpu_latency_qos_request_active(&qos->req))
		cpu_latency_qos_remove_request(&qos->req);
	smp_store_release(&qos->initialized, false);
	mutex_unlock(&qos->lock);
	mutex_destroy(&qos->lock);
}
