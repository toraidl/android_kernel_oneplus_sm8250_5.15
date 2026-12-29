// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2018-2020 Oplus. All rights reserved.
 */
#include "powerkey_monitor.h"
#include "theia_kevent_kernel.h"
#include "theia_trace.h"

#define BLACK_MAX_WRITE_NUMBER          50
#define BLACK_SLOW_STATUS_TIMEOUT_MS    20000
#define BLACK_ERROR_RECOVERY_MS         200000
#define PROC_BLACK_SWITCH               "blackSwitch"

#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
static struct delayed_work g_check_dt_work;
static int g_check_dt_retry_count;
#define CHECK_DT_DELAY_MS 5000
#endif

#define BLACK_DEBUG_PRINTK(a, arg...) \
	pr_info("[black_screen_check]: " a, ##arg)

struct pwrkey_monitor_data g_black_data = {
	.is_panic = 0,
	.status = BLACK_STATUS_INIT,
	.blank = THEIA_PANEL_BLANK_VALUE,
	.timeout_ms = BLACK_SLOW_STATUS_TIMEOUT_MS,
	.get_log = 1,
	.error_count = 0,
#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
	.is_fold_dev = false,
	.active_panel = NULL,
	.active_panel_second = NULL,
	.cookie = NULL,
	.cookie_second = NULL,
#endif
};

static const char * const black_last_skip_block_stages[] = {
	"LIGHT_setScreenState_",
	"POWERKEY_interceptKeyBeforeQueueing",
};

static const char * const black_skip_stages[] = {
	"CANCELED_",
};

#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
static const char * const black_skip_stages_fold[] = {
	"POWER_wakeUpInternal",
};
#endif

static int bl_start_check_systemid = -1;
extern bool error_flag;
extern u64 mLastPwkTime;
extern u64 FrequencyInterval;

int black_screen_timer_restart(void)
{
	BLACK_DEBUG_PRINTK("%s enter: blank=%d status=%d\n", __func__,
			   g_black_data.blank, g_black_data.status);

	if (g_black_data.status != BLACK_STATUS_CHECK_ENABLE &&
	    g_black_data.status != BLACK_STATUS_CHECK_DEBUG)
		return g_black_data.status;

	if (!is_system_boot_completed())
		return -1;

	if (g_black_data.blank == THEIA_PANEL_BLANK_VALUE && !error_flag) {
		bl_start_check_systemid = get_systemserver_pid();
		mod_timer(&g_black_data.timer, jiffies + msecs_to_jiffies(g_black_data.timeout_ms));
		theia_pwk_stage_start("POWERKEY_START_BL");
		return 0;
	}
	return g_black_data.blank;
}
EXPORT_SYMBOL_GPL(black_screen_timer_restart);

void send_black_screen_dcs_msg(void)
{
	char stages[512] = {0};
	u64 ts = ktime_to_ms(ktime_get());

	if (mLastPwkTime > 0 && (ts - mLastPwkTime) < FrequencyInterval)
		return;

	mLastPwkTime = ts;
	get_pwkey_stages(stages, sizeof(stages));
	trace_black_screen_monitor(get_timestamp_ms(), SYSTEM_ID, PWKKEY_DCS_TAG,
				   PWKKEY_DCS_EVENTID, PWKKEY_BLACK_SCREEN_DCS_LOGTYPE,
				   g_black_data.error_id, g_black_data.error_count,
				   get_systemserver_pid(), stages);
}

static void delete_timer_black(char *reason, bool cancel)
{
	del_timer(&g_bright_data.timer);
	del_timer(&g_black_data.timer);

	if (cancel && g_black_data.error_count != 0) {
		g_black_data.error_count = 0;
		strscpy(g_black_data.error_id, "null", sizeof(g_black_data.error_id));
	}

	theia_pwk_stage_end(reason);
}

static int black_screen_cancel_proc_show(struct seq_file *seq_file, void *data)
{
	seq_printf(seq_file, "%s called\n", __func__);
	return 0;
}

static int black_screen_cancel_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, black_screen_cancel_proc_show, NULL);
}

static ssize_t black_screen_cancel_proc_write(struct file *file, const char __user *buf,
					      size_t count, loff_t *off)
{
	char buffer[40] = {0};
	char cancel_str[64] = {0};
	size_t n = min_t(size_t, count, sizeof(buffer) - 1);

	if (g_black_data.status == BLACK_STATUS_INIT ||
	    g_black_data.status == BLACK_STATUS_INIT_FAIL)
		return count;

	if (copy_from_user(buffer, buf, n))
		return -EFAULT;
	buffer[n] = '\0';

	scnprintf(cancel_str, sizeof(cancel_str), "CANCELED_BL_%s", buffer);
	delete_timer_black(cancel_str, true);

	return count;
}

static ssize_t black_screen_cancel_proc_read(struct file *file, char __user *buf,
					     size_t count, loff_t *off)
{
	return 0;
}

static const struct proc_ops black_screen_cancel_proc_fops = {
	.proc_open = black_screen_cancel_proc_open,
	.proc_read = black_screen_cancel_proc_read,
	.proc_write = black_screen_cancel_proc_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static bool is_black_last_stage_skip(void)
{
	int i;
	char stage[64] = {0};

	get_last_pwkey_stage(stage, sizeof(stage));
	for (i = 0; i < ARRAY_SIZE(black_last_skip_block_stages); i++) {
		if (strstr(stage, black_last_skip_block_stages[i]) != NULL)
			return true;
	}
	return false;
}

static bool is_black_contain_skip_stage(void)
{
	char stages[512] = {0};
	int i;

	get_pwkey_stages(stages, sizeof(stages));
	for (i = 0; i < ARRAY_SIZE(black_skip_stages); i++) {
		if (strstr(stages, black_skip_stages[i]) != NULL)
			return true;
	}

#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
	if (g_black_data.is_fold_dev) {
		for (i = 0; i < ARRAY_SIZE(black_skip_stages_fold); i++) {
			if (strstr(stages, black_skip_stages_fold[i]) != NULL)
				return true;
		}
	}
#endif
	return false;
}

static bool is_need_skip(void)
{
	return is_black_last_stage_skip() || is_black_contain_skip_stage() ||
	       is_slowkernel_skip();
}

static void black_error_happen_work(struct work_struct *work)
{
	struct pwrkey_monitor_data *bla_data =
		container_of(work, struct pwrkey_monitor_data, error_happen_work);
	struct timespec64 ts;

	if (is_need_skip()) {
		error_flag = false;
		return;
	}

	if (bla_data->error_count == 0) {
		ktime_get_real_ts64(&ts);
		scnprintf(g_black_data.error_id, sizeof(g_black_data.error_id),
			  "%d.%lld.%ld", get_systemserver_pid(),
			  (long long)ts.tv_sec, ts.tv_nsec);
	}

	if (bla_data->error_count < BLACK_MAX_WRITE_NUMBER) {
		bla_data->error_count++;
		send_black_screen_dcs_msg();
	}

	if (bla_data->is_panic && theia_allow_panic) {
		mod_timer(&g_recovery_data.timer,
			  jiffies + msecs_to_jiffies(BLACK_ERROR_RECOVERY_MS));
		BLACK_DEBUG_PRINTK("mod_timer g_recovery_data start\n");
	} else if (bla_data->is_panic) {
		pr_warn("[black_screen_check]: allow_panic=0: suppressing recovery timer\n");
	}

	BLACK_DEBUG_PRINTK("error_id=%s error_count=%u\n",
			   bla_data->error_id, bla_data->error_count);

	set_timer_started(true);
	error_flag = false;
	delete_timer_black("BL_SCREEN_ERROR_HAPPEN", false);
}

static void black_timer_func(struct timer_list *t)
{
	struct pwrkey_monitor_data *p = from_timer(p, t, timer);

	set_timer_started(false);
	error_flag = true;
#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
	if (!g_black_data.active_panel || !g_black_data.cookie) {
		error_flag = false;
		return;
	}
#endif

	if (bl_start_check_systemid == get_systemserver_pid())
		queue_work(system_freezable_wq, &p->error_happen_work);
	else
		error_flag = false;
}

#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
static void black_fb_notifier_callback(enum panel_event_notifier_tag tag,
	struct panel_event_notification *notification, void *client_data)
{
	if (!notification)
		return;

	switch (notification->notif_type) {
	case THEIA_PANEL_BLANK_EVENT:
		g_black_data.blank = THEIA_PANEL_BLANK_VALUE;
		break;
	case THEIA_PANEL_UNBLANK_EVENT:
		g_black_data.blank = THEIA_PANEL_UNBLANK_VALUE;
		if (g_black_data.status != BLACK_STATUS_CHECK_DEBUG) {
			delete_timer_black("FINISH_FB", true);
			del_timer(&g_recovery_data.timer);
		}
		break;
	default:
		break;
	}
}

static int bl_register_panel_event_notify(void)
{
	void *cookie;

	cookie = panel_event_notifier_register(PANEL_EVENT_NOTIFICATION_PRIMARY,
				PANEL_EVENT_NOTIFIER_CLIENT_PRIMARY_THEIA_BLACK,
				g_black_data.active_panel, black_fb_notifier_callback, NULL);
	if (IS_ERR_OR_NULL(cookie)) {
		pr_warn("[black_screen_check]: panel_event_notifier_register failed: %ld\n",
			IS_ERR(cookie) ? PTR_ERR(cookie) : -EINVAL);
		return -1;
	}
	g_black_data.cookie = cookie;
	return 0;
}

static int bl_register_panel_second_event_notify(void)
{
	void *cookie;

	cookie = panel_event_notifier_register(PANEL_EVENT_NOTIFICATION_SECONDARY,
				PANEL_EVENT_NOTIFIER_CLIENT_SECONDARY_THEIA_BLACK,
				g_black_data.active_panel_second, black_fb_notifier_callback, NULL);
	if (IS_ERR_OR_NULL(cookie)) {
		pr_warn("[black_screen_check]: secondary panel_event_notifier_register failed: %ld\n",
			IS_ERR(cookie) ? PTR_ERR(cookie) : -EINVAL);
		return -1;
	}
	g_black_data.cookie_second = cookie;
	return 0;
}

static struct drm_panel *theia_check_panel_dt(void)
{
	struct device_node *mdp, *child, *dsi, *pnode, *np;
	struct drm_panel *panel = NULL;
	int i, count;

	/* SM8250 DT layout: qcom,mdss_mdp children or qcom,dsi-display-primary. */
	mdp = of_find_compatible_node(NULL, NULL, "qcom,mdss_mdp");
	if (!mdp)
		mdp = of_find_node_by_name(NULL, "qcom,mdss_mdp");
	if (mdp) {
		for_each_child_of_node(mdp, child) {
			panel = of_drm_find_panel(child);
			if (!IS_ERR(panel)) {
				of_node_put(child);
				break;
			}
			panel = NULL;
		}
		of_node_put(mdp);
	}
	if (panel)
		return panel;

	dsi = of_find_node_by_name(NULL, "qcom,dsi-display-primary");
	if (dsi) {
		pnode = of_parse_phandle(dsi, "qcom,dsi-default-panel", 0);
		if (pnode) {
			panel = of_drm_find_panel(pnode);
			if (IS_ERR(panel))
				panel = NULL;
			of_node_put(pnode);
		}
		of_node_put(dsi);
	}
	if (panel)
		return panel;

	/* Donor fallback: oplus,dsi-display-dev / oplus,dsi-panel-primary. */
	np = of_find_node_by_name(NULL, "oplus,dsi-display-dev");
	if (!np)
		return NULL;

	count = of_count_phandle_with_args(np, "oplus,dsi-panel-primary", NULL);
	for (i = 0; i < count; i++) {
		pnode = of_parse_phandle(np, "oplus,dsi-panel-primary", i);
		panel = of_drm_find_panel(pnode);
		of_node_put(pnode);
		if (!IS_ERR(panel))
			break;
		panel = NULL;
	}
	of_node_put(np);
	return panel;
}

static struct drm_panel *theia_check_panel_second_dt(void)
{
	struct device_node *np, *node;
	struct drm_panel *panel = NULL;
	int i, count;

	np = of_find_node_by_name(NULL, "oplus,dsi-display-dev");
	if (!np)
		return NULL;

	count = of_count_phandle_with_args(np, "oplus,dsi-panel-secondary", NULL);
	for (i = 0; i < count; i++) {
		node = of_parse_phandle(np, "oplus,dsi-panel-secondary", i);
		panel = of_drm_find_panel(node);
		of_node_put(node);
		if (!IS_ERR(panel))
			break;
		panel = NULL;
	}
	of_node_put(np);
	return panel;
}

static int register_panel_event(void)
{
	int ret = -1;
	struct drm_panel *panel;
	struct drm_panel *panel_second;

	panel = theia_check_panel_dt();
	if (panel) {
		g_black_data.active_panel = panel;
		g_bright_data.active_panel = panel;
		ret = bl_register_panel_event_notify();
		ret |= br_register_panel_event_notify();
	} else {
		BLACK_DEBUG_PRINTK("no active primary panel yet\n");
	}

	if (g_black_data.is_fold_dev) {
		panel_second = theia_check_panel_second_dt();
		if (panel_second) {
			g_black_data.active_panel_second = panel_second;
			g_bright_data.active_panel_second = panel_second;
			ret |= bl_register_panel_second_event_notify();
			ret |= br_register_panel_second_event_notify();
		}
	}

	return ret;
}

static void check_dt_work_func(struct work_struct *work)
{
	if (register_panel_event()) {
		BLACK_DEBUG_PRINTK("register_panel_event failed, retries left=%d\n",
				   g_check_dt_retry_count);
		if (g_check_dt_retry_count > 0) {
			g_check_dt_retry_count--;
			queue_delayed_work(system_freezable_wq, &g_check_dt_work,
					   msecs_to_jiffies(CHECK_DT_DELAY_MS));
		} else {
			g_black_data.status = BLACK_STATUS_INIT_FAIL;
			g_bright_data.status = BRIGHT_STATUS_INIT_FAIL;
			BLACK_DEBUG_PRINTK("register_panel_event failed; pwrkey monitor disabled\n");
		}
	}
}
#endif

void black_screen_check_init(void)
{
#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
	struct device_node *np;
#endif
	g_black_data.status = BLACK_STATUS_INIT;

#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
	np = of_find_node_by_name(NULL, "ssc_interactive");
	if (np) {
		g_black_data.is_fold_dev = of_property_read_bool(np, "is-folding-device");
		of_node_put(np);
	} else {
		g_black_data.is_fold_dev = false;
	}

	g_black_data.active_panel = NULL;
	g_black_data.cookie = NULL;
	g_check_dt_retry_count = 3;
	INIT_DELAYED_WORK(&g_check_dt_work, check_dt_work_func);
	queue_delayed_work(system_freezable_wq, &g_check_dt_work,
			   msecs_to_jiffies(CHECK_DT_DELAY_MS));
#endif
	strscpy(g_black_data.error_id, "null", sizeof(g_black_data.error_id));

	if (!proc_create(PROC_BLACK_SWITCH, 0664, NULL, &black_screen_cancel_proc_fops))
		pr_warn("[black_screen_check]: blackSwitch proc node create failed\n");

	INIT_WORK(&g_black_data.error_happen_work, black_error_happen_work);
	timer_setup(&g_black_data.timer, black_timer_func, TIMER_DEFERRABLE);
	g_black_data.status = BLACK_STATUS_CHECK_ENABLE;
}

void black_screen_exit(void)
{
	BLACK_DEBUG_PRINTK("%s called\n", __func__);

	remove_proc_entry(PROC_BLACK_SWITCH, NULL);
	del_timer_sync(&g_black_data.timer);
	delete_timer_black("FINISH_DRIVER_EXIT", true);
	cancel_work_sync(&g_black_data.error_happen_work);
#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
	cancel_delayed_work_sync(&g_check_dt_work);
	if (!IS_ERR_OR_NULL(g_black_data.cookie)) {
		panel_event_notifier_unregister(g_black_data.cookie);
		g_black_data.cookie = NULL;
	}
	if (!IS_ERR_OR_NULL(g_black_data.cookie_second)) {
		panel_event_notifier_unregister(g_black_data.cookie_second);
		g_black_data.cookie_second = NULL;
	}
#endif
}
