// SPDX-License-Identifier: GPL-2.0-only
/*
 * RK826 wired SuperVOOC (65W) / VOOC (30W) MCU sub-driver for OPPO/OnePlus SM8250 (, Linux 5.15.197).
 *
 * Uses the factory-flashed SM8250 RK826 firmware (firmware flashing is
 * intentionally disabled).  Implements the exact 7-bit GPIO clock/data
 * protocol, thermal/SOC/voltage current-step negotiation, 25s watchdog,
 * and MP2650 suspend/unsuspend coordination.
 */
#include <linux/delay.h>
#include <linux/gpio.h>
#include <linux/i2c.h>
#include <linux/interrupt.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_gpio.h>
#include <linux/pinctrl/consumer.h>
#include <linux/pm_wakeup.h>
#include <linux/power_supply.h>
#include <linux/qti_power_supply.h>
#include <linux/slab.h>
#include <linux/timer.h>
#include <linux/workqueue.h>

#include "oplus_fastchg.h"

/* RK826 -> AP 7-bit protocol command codes */
#define VOOC_NOTIFY_FAST_PRESENT		0x52
#define VOOC_NOTIFY_LOW_TEMP_FULL		0x53
#define VOOC_NOTIFY_FAST_ABSENT			0x54
#define VOOC_NOTIFY_DATA_UNKNOWN		0x55
#define VOOC_NOTIFY_ALLOW_READING_IIC		0x58
#define VOOC_NOTIFY_BAD_CONNECTED		0x59
#define VOOC_NOTIFY_NORMAL_TEMP_FULL		0x5a
#define VOOC_NOTIFY_ADAPTER_FW_UPDATE		0x5b
#define VOOC_NOTIFY_TEMP_OVER			0x5c
#define VOOC_NOTIFY_BTB_TEMP_OVER		0x5d
#define VOOC_NOTIFY_ADAPTER_MODEL_FACTORY	0x5e

#define RK826_WATCHDOG_MS			25000

struct oplus_adapter_info {
	u8 id_min;
	u8 id_max;
	int power_mw;
	int subtype;
};

static const struct oplus_adapter_info oplus_adapter_table[] = {
	{ 0x00, 0x01, 20000, OPLUS_CHG_SUBTYPE_VOOC },
	{ 0x11, 0x12, 50000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x13, 0x13, 30000, OPLUS_CHG_SUBTYPE_VOOC },
	{ 0x14, 0x14, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x15, 0x16, 20000, OPLUS_CHG_SUBTYPE_VOOC },
	{ 0x17, 0x19, 30000, OPLUS_CHG_SUBTYPE_VOOC },
	{ 0x1a, 0x1b, 33000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x1c, 0x1e, 45000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x21, 0x21, 50000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x22, 0x22, 44000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x23, 0x23, 50000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x24, 0x27, 55000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x28, 0x28, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x29, 0x29, 30000, OPLUS_CHG_SUBTYPE_VOOC },
	{ 0x2a, 0x2e, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x31, 0x31, 50000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x32, 0x32, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x33, 0x33, 50000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x34, 0x34, 20000, OPLUS_CHG_SUBTYPE_VOOC },
	{ 0x35, 0x3e, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x41, 0x44, 30000, OPLUS_CHG_SUBTYPE_VOOC },
	{ 0x45, 0x45, 20000, OPLUS_CHG_SUBTYPE_VOOC },
	{ 0x46, 0x46, 30000, OPLUS_CHG_SUBTYPE_VOOC },
	{ 0x47, 0x48, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x49, 0x4a, 33000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x4b, 0x4e, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x51, 0x51, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x61, 0x61, 33000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x62, 0x62, 50000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x63, 0x63, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x64, 0x64, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x65, 0x65, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x66, 0x66, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x67, 0x68, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x69, 0x6a, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x6b, 0x6b, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x6c, 0x6d, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
	{ 0x6e, 0x6e, 65000, OPLUS_CHG_SUBTYPE_SVOOC },
};

struct oplus_rk826_dev {
	struct i2c_client *client;
	struct device *dev;
	struct mutex pinctrl_lock;
	struct mutex proto_lock;

	/* GPIOs from SM8250 DT */
	int switch1_gpio;
	int switch1_ctr1_gpio;
	int chargerid_switch_gpio;
	int chargerid_switch_gpio_pvt;
	int reset_gpio;
	int clock_gpio;
	int data_gpio;
	int asic_id_gpio;
	int data_irq;
	bool irq_registered;

	/* Pinctrl states */
	struct pinctrl *pinctrl;
	struct pinctrl_state *sw_act;
	struct pinctrl_state *sw_sleep;
	struct pinctrl_state *clk_act;
	struct pinctrl_state *clk_sleep;
	struct pinctrl_state *data_act;
	struct pinctrl_state *data_sleep;
	struct pinctrl_state *rst_act;
	struct pinctrl_state *rst_sleep;

	/* DT parameters (SM8250 defaults) */
	u32 vooc_version;
	u32 vooc_fw_type;
	u32 reply_bits;
	int low_temp;
	int high_temp;
	int over_low_temp;
	int over_high_temp;
	int normal_high_temp;
	int low_soc;
	int high_soc;
	int strategy_normal_cur;
	int strategy_ht0;
	int strategy_ht1;
	int strategy_ht2;
	int strategy_lt0;
	int strategy_lt1;
	int strategy_lt2;
	int strategy_hc0;
	int strategy_hc1;
	int strategy_hc2;
	int strategy_lc0;
	int strategy_lc1;
	int strategy_lc2;

	/* Runtime protocol state */
	int switch_mode;
	int batt_temp_status;
	bool mcu_awake;
	bool is_power_on;
	bool fastchg_allow;
	bool dummy_id_pending;
	bool adapter_model_pending;
	bool normalchg_disabled;
	bool w_soc_temp_to_mcu;
	bool need_adapter_reset;
	bool adapter_reset_tried;
	bool vooc_probe_exhausted;
	int pre_ret_info;
	int ramp_lvl;
	int volt_taper_lvl;
	u8 vlow_streak;
	u8 unplug_debounce;
	unsigned long float_seen_jiffies;
	unsigned long vooc_wait_since_jiffies;
	u8 last_rx_data;
	u8 last_adapter_id;
	int last_ret_info;
	u32 irq_count;
	u32 wdt_expire_count;

	struct work_struct fastchg_work;
	struct work_struct wdt_work;
	struct delayed_work check_charger_out_work;
	struct timer_list wdt_timer;
	struct wakeup_source *ws;
};

/* Stock 4.19 oplus_vooc.c strategy1 thermal hysteresis states */
enum {
	RK826_BAT_TEMP_NORMAL_HIGH = 0,
	RK826_BAT_TEMP_HIGH0,
	RK826_BAT_TEMP_HIGH1,
	RK826_BAT_TEMP_HIGH2,
	RK826_BAT_TEMP_LOW0,
	RK826_BAT_TEMP_LOW1,
	RK826_BAT_TEMP_LOW2,
};

static struct oplus_rk826_dev *g_rk826;

/* ---------------- GPIO & Pinctrl Helpers ---------------- */
static void rk826_set_clock_active(struct oplus_rk826_dev *rk)
{
	mutex_lock(&rk->pinctrl_lock);
	if (!IS_ERR_OR_NULL(rk->clk_sleep))
		pinctrl_select_state(rk->pinctrl, rk->clk_sleep);
	gpio_direction_output(rk->clock_gpio, 0);
	mutex_unlock(&rk->pinctrl_lock);
}

static void rk826_set_clock_sleep(struct oplus_rk826_dev *rk)
{
	mutex_lock(&rk->pinctrl_lock);
	if (!IS_ERR_OR_NULL(rk->clk_act))
		pinctrl_select_state(rk->pinctrl, rk->clk_act);
	gpio_direction_output(rk->clock_gpio, 1);
	mutex_unlock(&rk->pinctrl_lock);
}

static void rk826_set_data_active(struct oplus_rk826_dev *rk)
{
	mutex_lock(&rk->pinctrl_lock);
	gpio_direction_input(rk->data_gpio);
	if (!IS_ERR_OR_NULL(rk->data_act))
		pinctrl_select_state(rk->pinctrl, rk->data_act);
	mutex_unlock(&rk->pinctrl_lock);
}

static void rk826_set_data_sleep(struct oplus_rk826_dev *rk)
{
	mutex_lock(&rk->pinctrl_lock);
	if (!IS_ERR_OR_NULL(rk->data_sleep))
		pinctrl_select_state(rk->pinctrl, rk->data_sleep);
	gpio_direction_output(rk->data_gpio, 0);
	mutex_unlock(&rk->pinctrl_lock);
}

static void rk826_set_switch_mode(struct oplus_rk826_dev *rk, int mode)
{
	mutex_lock(&rk->pinctrl_lock);
	if (mode == OPLUS_SWITCH_VOOC_MODE) {
		if (gpio_is_valid(rk->chargerid_switch_gpio))
			gpio_direction_output(rk->chargerid_switch_gpio, 1);
		if (gpio_is_valid(rk->chargerid_switch_gpio_pvt))
			gpio_direction_output(rk->chargerid_switch_gpio_pvt, 1);
		if (!IS_ERR_OR_NULL(rk->sw_act))
			pinctrl_select_state(rk->pinctrl, rk->sw_act);
		gpio_direction_output(rk->switch1_gpio, 1);
		if (gpio_is_valid(rk->switch1_ctr1_gpio))
			gpio_direction_output(rk->switch1_ctr1_gpio, 0);
	} else {
		if (!IS_ERR_OR_NULL(rk->sw_sleep))
			pinctrl_select_state(rk->pinctrl, rk->sw_sleep);
		gpio_direction_output(rk->switch1_gpio, 0);
		if (gpio_is_valid(rk->switch1_ctr1_gpio))
			gpio_direction_output(rk->switch1_ctr1_gpio, 0);
		if (gpio_is_valid(rk->chargerid_switch_gpio))
			gpio_direction_output(rk->chargerid_switch_gpio, 0);
		if (gpio_is_valid(rk->chargerid_switch_gpio_pvt))
			gpio_direction_output(rk->chargerid_switch_gpio_pvt, 0);
	}
	rk->switch_mode = mode;
	mutex_unlock(&rk->pinctrl_lock);
}

static void rk826_reset_mcu(struct oplus_rk826_dev *rk)
{
	/* RK826 active_level = 1, sleep_level = 0 (stock oplus_vooc_fw.c) */
	mutex_lock(&rk->pinctrl_lock);
	gpio_direction_output(rk->switch1_gpio, 0);
	gpio_direction_output(rk->reset_gpio, 1);
	if (!IS_ERR_OR_NULL(rk->rst_act))
		pinctrl_select_state(rk->pinctrl, rk->rst_act);
	gpio_set_value(rk->reset_gpio, 1);
	usleep_range(10000, 11000);
	gpio_set_value(rk->reset_gpio, 0);
	usleep_range(10000, 11000);
	gpio_set_value(rk->reset_gpio, 1);
	usleep_range(5000, 6000);
	if (rk->switch_mode == OPLUS_SWITCH_VOOC_MODE)
		gpio_direction_output(rk->switch1_gpio, 1);
	rk->mcu_awake = true;
	mutex_unlock(&rk->pinctrl_lock);
}

static void rk826_sleep_mcu(struct oplus_rk826_dev *rk)
{
	mutex_lock(&rk->pinctrl_lock);
	gpio_direction_output(rk->switch1_gpio, 0);
	gpio_direction_output(rk->reset_gpio, 0);
	usleep_range(10000, 11000);
	if (!IS_ERR_OR_NULL(rk->rst_act))
		pinctrl_select_state(rk->pinctrl, rk->rst_act);
	gpio_set_value(rk->reset_gpio, 1);
	usleep_range(10000, 11000);
	gpio_direction_output(rk->reset_gpio, 0);
	usleep_range(1000, 1500);
	rk->mcu_awake = false;
	mutex_unlock(&rk->pinctrl_lock);
}

static irqreturn_t rk826_data_irq_handler(int irq, void *dev_id)
{
	struct oplus_rk826_dev *rk = dev_id;

	rk->irq_count++;
	schedule_work(&rk->fastchg_work);
	return IRQ_HANDLED;
}

static void rk826_eint_register(struct oplus_rk826_dev *rk)
{
	int ret;

	if (rk->irq_registered || rk->data_irq <= 0)
		return;
	rk826_set_data_active(rk);
	ret = request_irq(rk->data_irq, rk826_data_irq_handler,
			  IRQF_TRIGGER_RISING, "oplus_rk826_data", rk);
	if (ret < 0)
		dev_err(rk->dev, "rk826 request_irq(%d) failed: %d\n",
			rk->data_irq, ret);
	else
		rk->irq_registered = true;
}

static void rk826_eint_unregister(struct oplus_rk826_dev *rk)
{
	if (!rk->irq_registered || rk->data_irq <= 0)
		return;
	free_irq(rk->data_irq, rk);
	rk->irq_registered = false;
}

/* ---------------- 7-Bit Bit-Bang Wire Protocol ---------------- */
static int rk826_read_ap_bit(struct oplus_rk826_dev *rk)
{
	rk826_set_clock_active(rk);
	usleep_range(1000, 1100);
	rk826_set_clock_sleep(rk);
	usleep_range(19000, 19500);
	return gpio_get_value(rk->data_gpio) ? 1 : 0;
}

static void rk826_reply_mcu(struct oplus_rk826_dev *rk, int ret_info, int dev_type)
{
	int i;
	int bits = (rk->reply_bits == 7) ? 7 : 4;

	if (!rk->w_soc_temp_to_mcu) {
		for (i = 1; i < bits; i++) {
			gpio_set_value(rk->data_gpio,
				       (ret_info >> (bits - i - 1)) & 0x01);
			rk826_set_clock_active(rk);
			usleep_range(1000, 1100);
			rk826_set_clock_sleep(rk);
			usleep_range(19000, 19500);
		}
		gpio_set_value(rk->data_gpio, dev_type & 0x01);
		rk826_set_clock_active(rk);
		usleep_range(1000, 1100);
		rk826_set_clock_sleep(rk);
		usleep_range(19000, 19500);
	} else {
		rk->w_soc_temp_to_mcu = false;
		for (i = 0; i < bits; i++) {
			gpio_set_value(rk->data_gpio,
				       (ret_info >> (bits - i - 1)) & 0x01);
			rk826_set_clock_active(rk);
			usleep_range(1000, 1100);
			rk826_set_clock_sleep(rk);
			usleep_range(19000, 19500);
		}
	}
}

static void rk826_decode_adapter(u8 id, int *power_mw, int *subtype)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(oplus_adapter_table); i++) {
		if (id >= oplus_adapter_table[i].id_min &&
		    id <= oplus_adapter_table[i].id_max) {
			*power_mw = oplus_adapter_table[i].power_mw;
			*subtype = oplus_adapter_table[i].subtype;
			return;
		}
	}
	*power_mw = 30000;
	*subtype = OPLUS_CHG_SUBTYPE_VOOC;
}

static int rk826_strategy1_temp_level(struct oplus_rk826_dev *rk, int temp_deci)
{
	int ret = rk->strategy_normal_cur;

	/* Stock 4.19 oplus_vooc_set_current_1_temp_normal_range() hysteresis */
	switch (rk->batt_temp_status) {
	case RK826_BAT_TEMP_NORMAL_HIGH:
		if (temp_deci > rk->strategy_ht0) {
			rk->batt_temp_status = RK826_BAT_TEMP_HIGH0;
			ret = rk->strategy_hc0;
		} else {
			ret = rk->strategy_normal_cur;
		}
		break;
	case RK826_BAT_TEMP_HIGH0:
		if (temp_deci > rk->strategy_ht1) {
			rk->batt_temp_status = RK826_BAT_TEMP_HIGH1;
			ret = rk->strategy_hc1;
		} else if (temp_deci < rk->strategy_lt0) {
			rk->batt_temp_status = RK826_BAT_TEMP_LOW0;
			ret = rk->strategy_lc0;
		} else {
			ret = rk->strategy_hc0;
		}
		break;
	case RK826_BAT_TEMP_HIGH1:
		if (temp_deci > rk->strategy_ht2) {
			rk->batt_temp_status = RK826_BAT_TEMP_HIGH2;
			ret = rk->strategy_hc2;
		} else if (temp_deci < rk->strategy_lt1) {
			rk->batt_temp_status = RK826_BAT_TEMP_LOW1;
			ret = rk->strategy_lc1;
		} else {
			ret = rk->strategy_hc1;
		}
		break;
	case RK826_BAT_TEMP_HIGH2:
		if (temp_deci < rk->strategy_lt2) {
			rk->batt_temp_status = RK826_BAT_TEMP_LOW2;
			ret = rk->strategy_lc2;
		} else {
			ret = rk->strategy_hc2;
		}
		break;
	case RK826_BAT_TEMP_LOW0:
		if (temp_deci > rk->strategy_ht0) {
			rk->batt_temp_status = RK826_BAT_TEMP_HIGH0;
			ret = rk->strategy_hc0;
		} else {
			ret = rk->strategy_lc0;
		}
		break;
	case RK826_BAT_TEMP_LOW1:
		if (temp_deci > rk->strategy_ht1) {
			rk->batt_temp_status = RK826_BAT_TEMP_HIGH1;
			ret = rk->strategy_hc1;
		} else if (temp_deci < rk->strategy_lt0) {
			rk->batt_temp_status = RK826_BAT_TEMP_LOW0;
			ret = rk->strategy_lc0;
		} else {
			ret = rk->strategy_lc1;
		}
		break;
	case RK826_BAT_TEMP_LOW2:
		if (temp_deci > rk->strategy_ht2) {
			rk->batt_temp_status = RK826_BAT_TEMP_HIGH2;
			ret = rk->strategy_hc2;
		} else if (temp_deci < rk->strategy_lt1) {
			rk->batt_temp_status = RK826_BAT_TEMP_LOW1;
			ret = rk->strategy_lc1;
		} else {
			ret = rk->strategy_lc2;
		}
		break;
	default:
		rk->batt_temp_status = RK826_BAT_TEMP_NORMAL_HIGH;
		ret = rk->strategy_normal_cur;
		break;
	}

	return ret;
}

static int rk826_wire_to_logical_lvl(const struct oplus_rk826_dev *rk, int wire_lvl)
{
	/*
	 * 4-bit LEMON RK826 firmware (vooc-fw-type = 7 on 19805/20809/20828)
	 * maps 2.0A -> 0x02 and 2.5A -> 0x01 on the wire; normalize to a
	 * strictly monotonic logical scale (1 = 2.0A, 2 = 2.5A, 3..6).
	 */
	if (rk->reply_bits == 4 && rk->vooc_fw_type == 7) {
		if (wire_lvl == 0x02)
			return 1;
		if (wire_lvl == 0x01)
			return 2;
	}
	return wire_lvl;
}

static int rk826_logical_to_wire_lvl(const struct oplus_rk826_dev *rk, int logical_lvl)
{
	if (rk->reply_bits == 4 && rk->vooc_fw_type == 7) {
		if (logical_lvl == 1)
			return 0x02;
		if (logical_lvl == 2)
			return 0x01;
	}
	return logical_lvl;
}

static int rk826_compute_current_level(struct oplus_rk826_dev *rk,
				       const struct oplus_chg_telemetry *t)
{
	int max_lvl = (rk->reply_bits == 7) ? 12 : 6;
	int lvl = rk826_wire_to_logical_lvl(rk, rk826_strategy1_temp_level(rk, t->temp_deci));
	int cap_lvl = clamp(oplus_svooc_max_lvl, 1, max_lvl);

	/* SOC taper (stock 4.19 oplus_vooc.c lines 1717-1735) */
	if (t->soc > 85)
		lvl = min(lvl, 3);
	else if (t->soc > 75)
		lvl = min(lvl, 5);

	/*
	 * ColorOS cool_down throttling (stock 4.19 oplus_vooc.c:1036-1099):
	 * cool_down >= 1 is a direct current-level index (1 = lowest, max_lvl = highest).
	 */
	if (g_oplus_chg.cool_down > 0) {
		int cd_lvl = clamp(g_oplus_chg.cool_down, 1, max_lvl);

		lvl = min(lvl, cd_lvl);
	}

	/*
	 * Adaptive IR-aware soft-start + immediate voltage ceiling with safe
	 * hysteresis recovery for 2S 4.45V/cell packs:
	 * - Immediately caps current when pack/cell voltage approaches 4.45V/cell
	 *   so aged/high-IR cells do not overshoot into RK826 0x5a (early full).
	 * - Allows slow +1 recovery only when SOC <= 75% and voltage stays below
	 *   8550 mV for 3 consecutive samples (healthy pack recovering from a brief
	 *   handshake transient).
	 */
	{
		int vcheck = t->cells_valid ?
			     max(t->vpack_mv, t->vcell_max_mv * OPLUS_CELL_COUNT) :
			     t->vpack_mv;

		if (vcheck >= 8860) {
			rk->vlow_streak = 0;
			rk->volt_taper_lvl = min(rk->volt_taper_lvl, 1);
		} else if (vcheck >= 8800) {
			rk->vlow_streak = 0;
			rk->volt_taper_lvl = min(rk->volt_taper_lvl, 2);
		} else if (vcheck >= 8740) {
			rk->vlow_streak = 0;
			rk->volt_taper_lvl = min(rk->volt_taper_lvl, 3);
		} else if (vcheck >= 8680) {
			rk->vlow_streak = 0;
			rk->volt_taper_lvl = min(rk->volt_taper_lvl, 4);
		} else {
			if (vcheck < 8620 && t->ibatt_ma >= 500 && rk->ramp_lvl < cap_lvl)
				rk->ramp_lvl++;
			if (vcheck < 8550 && t->ibatt_ma >= 500 && t->soc <= 75) {
				if (++rk->vlow_streak >= 3) {
					if (rk->volt_taper_lvl < cap_lvl)
						rk->volt_taper_lvl++;
					rk->vlow_streak = 0;
				}
			} else {
				rk->vlow_streak = 0;
			}
		}
	}
	if (rk->ramp_lvl > 0)
		lvl = min(lvl, rk->ramp_lvl);
	lvl = min(lvl, rk->volt_taper_lvl);
	lvl = min(lvl, cap_lvl);

	if (rk->pre_ret_info > 0 && t->soc > 75)
		lvl = min(lvl, rk->pre_ret_info);
	lvl = clamp(lvl, 1, max_lvl);
	rk->pre_ret_info = lvl;
	return rk826_logical_to_wire_lvl(rk, lvl);
}

static int rk826_encode_soc_temp(const struct oplus_chg_telemetry *t)
{
	int soc_range, temp_range;

	if (t->soc <= 50)
		soc_range = 0;
	else if (t->soc <= 75)
		soc_range = 1;
	else if (t->soc <= 85)
		soc_range = 2;
	else
		soc_range = 3;

	if (t->temp_deci < 50)
		temp_range = 0;
	else if (t->temp_deci < 120)
		temp_range = 1;
	else if (t->temp_deci < 160)
		temp_range = 2;
	else if (t->temp_deci < 250)
		temp_range = 3;
	else if (t->temp_deci < 430)
		temp_range = 4;
	else
		temp_range = 5;

	return (soc_range << 4) | temp_range;
}

static void rk826_hw_disengage_locked(struct oplus_rk826_dev *rk)
{
	del_timer(&rk->wdt_timer);
	rk826_eint_unregister(rk);
	if (rk->switch_mode != OPLUS_SWITCH_NORMAL_MODE)
		rk826_set_switch_mode(rk, OPLUS_SWITCH_NORMAL_MODE);
	if (rk->mcu_awake)
		rk826_sleep_mcu(rk);
}

static void rk826_enter_vooc_mode_locked(struct oplus_rk826_dev *rk)
{
	int retries;

	/*
	 * Align with stock 4.19 oplus_vooc_fw.c:switch_fast_chg():
	 * set clock sleep + data active, reset MCU while switch1 is 0 (AP),
	 * poll until reset_gpio settles high (up to 10 x 5ms), then switch
	 * D+/D- to VOOC and arm EINT without double-toggling switch1.
	 */
	rk826_set_clock_sleep(rk);
	rk826_set_data_active(rk);
	if (rk->switch_mode != OPLUS_SWITCH_NORMAL_MODE)
		rk826_set_switch_mode(rk, OPLUS_SWITCH_NORMAL_MODE);
	rk826_reset_mcu(rk);
	for (retries = 0; retries < 10; retries++) {
		if (gpio_get_value(rk->reset_gpio) == 1)
			break;
		usleep_range(5000, 5500);
	}
	if (gpio_get_value(rk->reset_gpio) != 1)
		dev_warn(rk->dev, "rk826: reset_gpio did not settle high after reset\n");
	rk826_set_switch_mode(rk, OPLUS_SWITCH_VOOC_MODE);
	rk826_eint_register(rk);
}

/* Stock 4.19 reset_fastchg_after_usbout() equivalent */
static void rk826_reset_after_usbout_locked(struct oplus_rk826_dev *rk)
{
	cancel_delayed_work(&rk->check_charger_out_work);
	rk826_hw_disengage_locked(rk);

	rk->dummy_id_pending = false;
	rk->adapter_model_pending = false;
	rk->normalchg_disabled = false;
	rk->w_soc_temp_to_mcu = false;
	rk->batt_temp_status = RK826_BAT_TEMP_NORMAL_HIGH;
	rk->ramp_lvl = 1;
	rk->volt_taper_lvl = rk826_wire_to_logical_lvl(rk, rk->strategy_normal_cur);
	rk->vlow_streak = 0;
	rk->unplug_debounce = 0;

	oplus_bms_set_allow_reading(true);
	g_oplus_chg.allow_i2c_reading = true;
	g_oplus_chg.sv_active = false;
	g_oplus_chg.sv_ing = false;
	g_oplus_chg.sv_to_normal = false;
	g_oplus_chg.sv_to_warm = false;
	g_oplus_chg.sv_dummy_started = false;
	g_oplus_chg.sv_transition_keep = false;
	g_oplus_chg.fast_chg_type = OPLUS_CHG_SUBTYPE_DEFAULT;
	g_oplus_chg.protocol_type = OPLUS_CHG_SUBTYPE_DEFAULT;
	g_oplus_chg.adapter_power_mw = 0;
	g_oplus_chg.ui_power_mw = 0;

	oplus_mp2650_suspend_charger(false);
	if (oplus_chg_is_charging_allowed())
		oplus_mp2650_enable_charging(true);
	else
		oplus_mp2650_enable_charging(false);

	if (rk->ws)
		__pm_relax(rk->ws);

	oplus_chg_sync_bms_state();
	oplus_chg_notify_hal_uevent();
	oplus_chg_notify_psy_changed();
	oplus_chg_kick_monitor_now();
}

static void rk826_exit_fastchg_locked(struct oplus_rk826_dev *rk, const char *reason,
				      bool to_normal, bool to_warm,
				      bool dummy_started, bool keep_transition)
{
	dev_info(rk->dev, "rk826: exit fastchg (%s, to_norm=%d to_warm=%d dummy=%d keep=%d)\n",
		 reason, to_normal ? 1 : 0, to_warm ? 1 : 0,
		 dummy_started ? 1 : 0, keep_transition ? 1 : 0);

	if (!keep_transition) {
		rk826_reset_after_usbout_locked(rk);
		g_oplus_chg.sv_to_normal = to_normal;
		g_oplus_chg.sv_to_warm = to_warm;
		g_oplus_chg.sv_dummy_started = dummy_started;
		return;
	}

	rk826_hw_disengage_locked(rk);

	rk->dummy_id_pending = false;
	rk->adapter_model_pending = false;
	rk->normalchg_disabled = false;
	rk->w_soc_temp_to_mcu = false;
	rk->batt_temp_status = RK826_BAT_TEMP_NORMAL_HIGH;
	rk->ramp_lvl = 1;
	rk->volt_taper_lvl = rk826_wire_to_logical_lvl(rk, rk->strategy_normal_cur);
	rk->vlow_streak = 0;
	rk->unplug_debounce = 0;

	oplus_bms_set_allow_reading(true);
	g_oplus_chg.allow_i2c_reading = true;
	g_oplus_chg.sv_active = false;
	g_oplus_chg.sv_ing = false;
	g_oplus_chg.sv_to_normal = to_normal;
	g_oplus_chg.sv_to_warm = to_warm;
	g_oplus_chg.sv_dummy_started = dummy_started;
	/*
	 * Hold online/status across the adapter's 10V->5V transition window
	 * (stock 4.19 oplus_vooc_check_charger_out 3000ms work).
	 */
	g_oplus_chg.sv_transition_keep = true;

	/*
	 * When exiting due to charging inhibit (mmi_disable / chg_up_limit /
	 * plc_bypass), immediately clear fast-charge HAL telemetry so UI drops
	 * the SuperVOOC badge while sv_transition_keep still holds usb/online=1.
	 */
	if (!oplus_chg_is_charging_allowed()) {
		g_oplus_chg.fast_chg_type = OPLUS_CHG_SUBTYPE_DEFAULT;
		g_oplus_chg.protocol_type = OPLUS_CHG_SUBTYPE_DEFAULT;
		g_oplus_chg.adapter_power_mw = 0;
		g_oplus_chg.ui_power_mw = 0;
	}

	/* Restore normal 2S charger path on MP2650 after 350ms settle */
	oplus_mp2650_suspend_charger(false);
	if (oplus_chg_is_charging_allowed())
		oplus_mp2650_enable_charging(true);
	else
		oplus_mp2650_enable_charging(false);

	if (rk->ws)
		__pm_relax(rk->ws);

	mod_delayed_work(system_wq, &rk->check_charger_out_work,
			 msecs_to_jiffies(OPLUS_VOOC_CHECK_CHARGER_OUT_MS));

	oplus_chg_sync_bms_state();
	oplus_chg_notify_hal_uevent();
	oplus_chg_notify_psy_changed();
	oplus_chg_kick_monitor_now();
}

static void rk826_check_charger_out_work_fn(struct work_struct *work)
{
	struct oplus_rk826_dev *rk = container_of(to_delayed_work(work),
						  struct oplus_rk826_dev,
						  check_charger_out_work);
	struct oplus_chg_telemetry t;
	int mp_vbus = 0;

	mutex_lock(&rk->proto_lock);
	if (g_oplus_chg.sv_active) {
		g_oplus_chg.sv_transition_keep = false;
		mutex_unlock(&rk->proto_lock);
		return;
	}

	memset(&t, 0, sizeof(t));
	oplus_chg_read_telemetry_ex(&t, false);
	if (g_oplus_chg.mp2650_ready)
		mp_vbus = oplus_mp2650_get_vbus_mv();

	if (!t.usb_present && mp_vbus < 2000) {
		dev_info(rk->dev, "rk826: check_charger_out confirmed unplug (mp_vbus=%dmV)\n",
			 mp_vbus);
		rk826_reset_after_usbout_locked(rk);
	} else {
		dev_info(rk->dev,
			 "rk826: check_charger_out present (usb=%d mp_vbus=%dmV to_norm=%d to_warm=%d dummy=%d)\n",
			 t.usb_present, mp_vbus,
			 g_oplus_chg.sv_to_normal ? 1 : 0,
			 g_oplus_chg.sv_to_warm ? 1 : 0,
			 g_oplus_chg.sv_dummy_started ? 1 : 0);
		g_oplus_chg.sv_transition_keep = false;
		oplus_chg_sync_bms_state();
		oplus_chg_notify_hal_uevent();
		oplus_chg_notify_psy_changed();
		oplus_chg_kick_monitor_now();
	}
	mutex_unlock(&rk->proto_lock);
}

static bool rk826_is_allow_fast_chg_real(const struct oplus_rk826_dev *rk,
					 const struct oplus_chg_telemetry *t)
{
	if (!t->valid || !oplus_chg_is_charging_allowed())
		return false;
	if (t->pd_sdp || t->usb_vbus_mv >= 7500)
		return false;
	if (t->usb_type != POWER_SUPPLY_TYPE_USB_DCP &&
	    t->usb_type != POWER_SUPPLY_TYPE_USB_PD &&
	    t->usb_real_type != QTI_POWER_SUPPLY_TYPE_USB_FLOAT)
		return false;
	if (g_oplus_chg.sv_to_normal)
		return false;
	if (g_oplus_chg.sv_to_warm &&
	    t->temp_deci > rk->normal_high_temp - 20)
		return false;
	if (t->temp_deci < rk->low_temp || t->temp_deci >= rk->high_temp)
		return false;
	if (t->soc < rk->low_soc || t->soc > rk->high_soc)
		return false;
	if (t->vpack_mv >= (OPLUS_VFLOAT_NORMAL_MV * OPLUS_CELL_COUNT))
		return false;
	return true;
}

static void rk826_complete_dummy_probe_locked(struct oplus_rk826_dev *rk,
					      const char *reason)
{
	dev_info(rk->dev,
		 "rk826: dummy fastchg latched (%s, id=0x%02x proto=%d ui_mw=%d)\n",
		 reason, g_oplus_chg.fast_chg_type, g_oplus_chg.protocol_type,
		 g_oplus_chg.ui_power_mw);

	cancel_delayed_work(&rk->check_charger_out_work);
	rk826_hw_disengage_locked(rk);

	rk->dummy_id_pending = false;
	rk->adapter_model_pending = false;
	rk->normalchg_disabled = false;
	rk->w_soc_temp_to_mcu = false;
	rk->batt_temp_status = RK826_BAT_TEMP_NORMAL_HIGH;
	rk->ramp_lvl = 1;
	rk->volt_taper_lvl = rk826_wire_to_logical_lvl(rk, rk->strategy_normal_cur);
	rk->vlow_streak = 0;
	rk->unplug_debounce = 0;

	oplus_bms_set_allow_reading(true);
	g_oplus_chg.allow_i2c_reading = true;
	g_oplus_chg.sv_active = false;
	g_oplus_chg.sv_ing = false;
	g_oplus_chg.sv_to_normal = false;
	g_oplus_chg.sv_to_warm = false;
	g_oplus_chg.sv_dummy_started = true;
	g_oplus_chg.sv_transition_keep = false;

	oplus_mp2650_suspend_charger(false);
	oplus_mp2650_enable_charging(oplus_chg_is_charging_allowed());

	if (rk->ws)
		__pm_relax(rk->ws);

	oplus_chg_sync_bms_state();
	oplus_chg_notify_hal_uevent();
	oplus_chg_notify_psy_changed();
	oplus_chg_kick_monitor_now();
}

static void rk826_wdt_work_fn(struct work_struct *work)
{
	struct oplus_rk826_dev *rk = container_of(work, struct oplus_rk826_dev, wdt_work);
	int mp_vbus = 0;

	mutex_lock(&rk->proto_lock);
	if (!g_oplus_chg.sv_active && !rk->dummy_id_pending &&
	    rk->switch_mode != OPLUS_SWITCH_VOOC_MODE) {
		mutex_unlock(&rk->proto_lock);
		return;
	}
	rk->wdt_expire_count++;
	if (g_oplus_chg.mp2650_ready)
		mp_vbus = oplus_mp2650_get_vbus_mv();
	if (rk->dummy_id_pending && mp_vbus >= 2000) {
		if (g_oplus_chg.fast_chg_type == OPLUS_CHG_SUBTYPE_DEFAULT) {
			g_oplus_chg.fast_chg_type = OPLUS_CHG_SUBTYPE_VOOC;
			g_oplus_chg.protocol_type = OPLUS_CHG_SUBTYPE_VOOC;
			g_oplus_chg.adapter_power_mw = 20000;
			g_oplus_chg.ui_power_mw = 20000;
		}
		rk826_complete_dummy_probe_locked(rk, "dummy_id_timeout");
		mutex_unlock(&rk->proto_lock);
		return;
	}
	rk->dummy_id_pending = false;
	rk826_exit_fastchg_locked(rk, "watchdog_timeout", false, false,
				  mp_vbus >= 2000, mp_vbus >= 2000);
	mutex_unlock(&rk->proto_lock);
}

static void rk826_wdt_timer_cb(struct timer_list *t)
{
	struct oplus_rk826_dev *rk = from_timer(rk, t, wdt_timer);

	schedule_work(&rk->wdt_work);
}

static void rk826_fastchg_work_fn(struct work_struct *work)
{
	struct oplus_rk826_dev *rk = container_of(work, struct oplus_rk826_dev, fastchg_work);
	struct oplus_chg_telemetry t;
	int i, bit, ret_info = 0x02;
	u8 data = 0, data_head = 0;
	bool skip_reply = false;
	bool exit_delay_350ms = false;
	bool pending_exit = false;
	bool exit_to_normal = false;
	bool exit_to_warm = false;
	bool exit_dummy = false;
	bool exit_keep = false;
	bool dummy_complete = false;
	const char *exit_reason = NULL;

	mutex_lock(&rk->proto_lock);

	/* Drop stale EINT work queued before a normal-mode exit or abort */
	if (rk->switch_mode != OPLUS_SWITCH_VOOC_MODE) {
		rk826_eint_unregister(rk);
		mutex_unlock(&rk->proto_lock);
		return;
	}

	usleep_range(2000, 2200);
	if (gpio_get_value(rk->data_gpio) != 1) {
		mutex_unlock(&rk->proto_lock);
		return;
	}

	rk826_eint_unregister(rk);
	rk->mcu_awake = true;

	for (i = 0; i < 7; i++) {
		bit = rk826_read_ap_bit(rk);
		data |= (u8)(bit << (6 - i));
		if (i == 2)
			data_head = data;
	}
	rk->last_rx_data = data;
	dev_info(rk->dev, "rk826: rx=0x%02x (head=0x%02x pending_id=%d)\n",
		 data, data_head, rk->adapter_model_pending ? 1 : 0);

	/* Stock 4.19 oplus_vooc_recv_errcode() */
	if (data_head == 0x70 && rk->reply_bits == 7) {
		bool was_active = g_oplus_chg.sv_active;

		dev_warn(rk->dev, "rk826: mcu error code 0x%02x\n", data);
		rk826_hw_disengage_locked(rk);
		pending_exit = true;
		exit_reason = "mcu_errcode";
		exit_to_normal = (data == 0x74);
		exit_dummy = was_active && (data != 0x74);
		exit_keep = true;
		skip_reply = true;
		exit_delay_350ms = true;
		goto out;
	}

	if ((data_head != 0x50) && !rk->adapter_model_pending) {
		rk826_hw_disengage_locked(rk);
		pending_exit = true;
		exit_reason = "bad_header";
		skip_reply = true;
		goto out;
	}

	if (data == VOOC_NOTIFY_FAST_PRESENT) {
		cancel_delayed_work(&rk->check_charger_out_work);
		memset(&t, 0, sizeof(t));
		oplus_chg_read_telemetry_ex(&t, false);
		rk->fastchg_allow = rk826_is_allow_fast_chg_real(rk, &t);

		if (rk->ws)
			__pm_stay_awake(rk->ws);
		rk->pre_ret_info = rk826_wire_to_logical_lvl(rk, rk->strategy_normal_cur);
		rk->batt_temp_status = RK826_BAT_TEMP_NORMAL_HIGH;
		rk->ramp_lvl = 1;
		rk->volt_taper_lvl = rk826_wire_to_logical_lvl(rk, rk->strategy_normal_cur);
		rk->vlow_streak = 0;
		rk->unplug_debounce = 0;
		rk->normalchg_disabled = false;
		rk->need_adapter_reset = false;
		rk->adapter_reset_tried = false;
		rk->vooc_probe_exhausted = false;
		rk->vooc_wait_since_jiffies = 0;
		rk->adapter_model_pending = (rk->vooc_version >= 5);
		g_oplus_chg.allow_i2c_reading = false;
		oplus_bms_set_allow_reading(false);

		if (rk->fastchg_allow) {
			rk->dummy_id_pending = false;
			g_oplus_chg.sv_active = true;
			g_oplus_chg.sv_ing = false;
			g_oplus_chg.sv_to_normal = false;
			g_oplus_chg.sv_to_warm = false;
			g_oplus_chg.sv_dummy_started = false;
			g_oplus_chg.sv_transition_keep = false;

			/* Limit MP2650 input during handshake before full suspend */
			oplus_mp2650_set_icl_ma(1200);
			oplus_chg_sync_bms_state();
			mod_timer(&rk->wdt_timer, jiffies + msecs_to_jiffies(RK826_WATCHDOG_MS));
		} else {
			/*
			 * Stock 4.19 fastchg_dummy_started path: SOC/voltage/temp
			 * is outside the real fast-charge window (e.g. plugged in
			 * or rebooted above 90% SOC). Briefly keep VOOC mode to
			 * read the adapter ID (direct on VOOC v5 / 20061, or via
			 * 0x5e -> ID on 19805 4-bit LEMON), then disengage back
			 * to safe 5V charging while showing the fast-charge icon.
			 */
			dev_info(rk->dev,
				 "rk826: dummy fastchg start (soc=%d%% vpack=%dmV temp=%d ver=%u)\n",
				 t.soc, t.vpack_mv, t.temp_deci, rk->vooc_version);
			rk->dummy_id_pending = true;
			g_oplus_chg.sv_active = false;
			g_oplus_chg.sv_ing = false;
			g_oplus_chg.sv_to_normal = false;
			g_oplus_chg.sv_to_warm = false;
			g_oplus_chg.sv_dummy_started = true;
			g_oplus_chg.sv_transition_keep = false;
			oplus_chg_sync_bms_state();
			mod_timer(&rk->wdt_timer, jiffies + msecs_to_jiffies(5000));
		}

		if (!rk->is_power_on) {
			rk->is_power_on = true;
			ret_info = 0x01;
		} else {
			ret_info = 0x02;
		}
	} else if (data == VOOC_NOTIFY_ADAPTER_MODEL_FACTORY) {
		rk->adapter_model_pending = true;
		ret_info = 0x02;
	} else if (rk->adapter_model_pending) {
		int pwr = 0, stype = OPLUS_CHG_SUBTYPE_VOOC;

		rk->adapter_model_pending = false;
		rk->last_adapter_id = data;
		if (data == 0x0f || data == 0x1f || data == 0x3f || data == 0x7f) {
			rk826_hw_disengage_locked(rk);
			pending_exit = true;
			exit_reason = "invalid_adapter_id";
			skip_reply = true;
			goto out;
		}
		rk826_decode_adapter(data, &pwr, &stype);
		g_oplus_chg.fast_chg_type = data ? data : OPLUS_CHG_SUBTYPE_VOOC;
		g_oplus_chg.protocol_type = stype;
		g_oplus_chg.adapter_power_mw = pwr;
		g_oplus_chg.ui_power_mw = min(pwr, OPLUS_DEVICE_POWER_MW);
		dev_info(rk->dev, "rk826: adapter_id=0x%02x subtype=%d power=%dmW dummy=%d\n",
			 data, stype, pwr, rk->dummy_id_pending ? 1 : 0);
		if (rk->dummy_id_pending || (!g_oplus_chg.sv_active && g_oplus_chg.sv_dummy_started)) {
			rk->dummy_id_pending = false;
			rk826_hw_disengage_locked(rk);
			dummy_complete = true;
			exit_reason = "dummy_adapter_id";
		} else {
			oplus_chg_notify_hal_uevent();
		}
		ret_info = 0x02;
	} else if (data == VOOC_NOTIFY_ALLOW_READING_IIC) {
		bool safety_trip;

		if (!g_oplus_chg.sv_active) {
			/*
			 * Legacy VOOC adapter that jumped straight to 0x58
			 * without 0x5e while in dummy mode: never enter direct
			 * charge; latch VOOC telemetry and disengage cleanly.
			 */
			if (g_oplus_chg.fast_chg_type == OPLUS_CHG_SUBTYPE_DEFAULT) {
				g_oplus_chg.fast_chg_type = OPLUS_CHG_SUBTYPE_VOOC;
				g_oplus_chg.protocol_type = OPLUS_CHG_SUBTYPE_VOOC;
				g_oplus_chg.adapter_power_mw = 20000;
				g_oplus_chg.ui_power_mw = 20000;
			}
			rk->dummy_id_pending = false;
			rk826_hw_disengage_locked(rk);
			dummy_complete = true;
			exit_reason = "dummy_no_adapter_id";
			ret_info = 0x03;
		} else {
		g_oplus_chg.sv_ing = true;
		g_oplus_chg.allow_i2c_reading = true;
		oplus_bms_set_allow_reading(true);
		memset(&t, 0, sizeof(t));
		oplus_chg_read_telemetry_ex(&t, true);
		if (t.valid) {
			mutex_lock(&g_oplus_chg.lock);
			g_oplus_chg.telem = t;
			mutex_unlock(&g_oplus_chg.lock);
		}
		oplus_mp2650_kick_wdt();

		/*
		 * SM8250 DT sets qcom,support_vooc_by_normal_charger_path:
		 * for SuperVOOC (10V direct charge), disable & suspend MP2650;
		 * for 5V VOOC, keep normal charger path with higher ICL.
		 */
		if (!rk->normalchg_disabled &&
		    g_oplus_chg.protocol_type == OPLUS_CHG_SUBTYPE_SVOOC) {
			oplus_mp2650_enable_charging(false);
			oplus_mp2650_suspend_charger(true);
			rk->normalchg_disabled = true;
		} else if (g_oplus_chg.protocol_type == OPLUS_CHG_SUBTYPE_VOOC) {
			oplus_mp2650_set_icl_ma(OPLUS_ICL_VOOC_5V_MA);
		}
		g_oplus_chg.allow_i2c_reading = false;
		oplus_bms_set_allow_reading(false);

		mod_timer(&rk->wdt_timer, jiffies + msecs_to_jiffies(RK826_WATCHDOG_MS));

		safety_trip = !t.valid || !oplus_chg_is_charging_allowed() ||
			      t.temp_deci < rk->over_low_temp ||
			      t.temp_deci > rk->over_high_temp ||
			      t.vpack_mv >= OPLUS_VPACK_HARD_OVP_MV ||
			      (t.cells_valid &&
			       (t.vcell_max_mv >= OPLUS_VCELL_HARD_OVP_MV ||
				t.cell_diff_mv >= OPLUS_VCELL_MAX_DIFF_MV));

		/* Hard safety guardrails during active SuperVOOC */
		if (safety_trip) {
			dev_warn(rk->dev,
				 "rk826: safety_limit valid=%d allow=%d temp=%d vpack=%d c1=%d c2=%d diff=%d\n",
				 t.valid ? 1 : 0, oplus_chg_is_charging_allowed() ? 1 : 0,
				 t.temp_deci, t.vpack_mv, t.cell1_mv, t.cell2_mv, t.cell_diff_mv);
			rk826_hw_disengage_locked(rk);
			pending_exit = true;
			exit_reason = "safety_limit";
			exit_to_warm = (t.temp_deci > rk->over_high_temp);
			exit_to_normal = !exit_to_warm &&
					 (t.vpack_mv >= OPLUS_VPACK_HARD_OVP_MV ||
					  (t.cells_valid && t.vcell_max_mv >= OPLUS_VCELL_HARD_OVP_MV));
			exit_keep = true;
			exit_delay_350ms = true;
			ret_info = 0x03;
		} else {
			ret_info = rk826_compute_current_level(rk, &t);
			dev_info(rk->dev,
				 "rk826: 0x58 soc=%d%% vpack=%dmV c1=%dmV c2=%dmV ibatt=%dmA ret=%d (ramp=%d taper=%d)\n",
				 t.soc, t.vpack_mv, t.cell1_mv, t.cell2_mv,
				 t.ibatt_ma, ret_info, rk->ramp_lvl, rk->volt_taper_lvl);
		}
		oplus_chg_sync_bms_state();
		oplus_chg_notify_hal_uevent();
		}
	} else if (data == VOOC_NOTIFY_LOW_TEMP_FULL) {
		if (rk->reply_bits != 7) {
			rk826_hw_disengage_locked(rk);
			pending_exit = true;
			exit_reason = "low_temp_full";
			exit_keep = true;
			exit_delay_350ms = true;
			ret_info = 0x02;
		} else {
		bool was_active = g_oplus_chg.sv_active;
		bool prev_allow = oplus_bms_get_allow_reading();

		g_oplus_chg.allow_i2c_reading = true;
		oplus_bms_set_allow_reading(true);
		memset(&t, 0, sizeof(t));
		oplus_chg_read_telemetry_ex(&t, true);
		if (t.valid) {
			mutex_lock(&g_oplus_chg.lock);
			g_oplus_chg.telem = t;
			mutex_unlock(&g_oplus_chg.lock);
		}
		if (was_active) {
			g_oplus_chg.allow_i2c_reading = prev_allow;
			oplus_bms_set_allow_reading(prev_allow);
		} else {
			g_oplus_chg.allow_i2c_reading = true;
			oplus_bms_set_allow_reading(true);
		}
		rk->w_soc_temp_to_mcu = true;
		ret_info = rk826_encode_soc_temp(&t);
		if (g_oplus_chg.sv_active)
			mod_timer(&rk->wdt_timer, jiffies + msecs_to_jiffies(RK826_WATCHDOG_MS));
		}
	} else if (data == VOOC_NOTIFY_NORMAL_TEMP_FULL) {
		/*
		 * Stock 4.19 oplus_vooc.c:1749-1759, 1945-1962:
		 * Disengage switch & sleep MCU before reply, wait 350ms for
		 * adapter 10V->5V transition, latch sv_to_normal (or sv_to_warm
		 * if in warm range), and never retry until cable unplug.
		 */
		bool warm_full = g_oplus_chg.telem.valid &&
				 g_oplus_chg.telem.temp_deci >= rk->normal_high_temp;

		rk826_hw_disengage_locked(rk);
		pending_exit = true;
		exit_reason = warm_full ? "warm_temp_full" : "normal_temp_full";
		exit_to_normal = !warm_full;
		exit_to_warm = warm_full;
		exit_keep = true;
		exit_delay_350ms = true;
		ret_info = 0x02;
	} else if (data == VOOC_NOTIFY_FAST_ABSENT) {
		int mp_vbus = g_oplus_chg.mp2650_ready ? oplus_mp2650_get_vbus_mv() : 0;
		bool still_plugged;

		memset(&t, 0, sizeof(t));
		oplus_chg_read_telemetry_ex(&t, false);
		still_plugged = t.usb_present || mp_vbus >= 2000;

		exit_dummy = still_plugged &&
			     (g_oplus_chg.sv_active || g_oplus_chg.sv_dummy_started);
		if (exit_dummy && rk->dummy_id_pending &&
		    g_oplus_chg.fast_chg_type == OPLUS_CHG_SUBTYPE_DEFAULT) {
			g_oplus_chg.fast_chg_type = OPLUS_CHG_SUBTYPE_VOOC;
			g_oplus_chg.protocol_type = OPLUS_CHG_SUBTYPE_VOOC;
			g_oplus_chg.adapter_power_mw = 20000;
			g_oplus_chg.ui_power_mw = 20000;
		}
		rk->dummy_id_pending = false;
		rk826_hw_disengage_locked(rk);
		pending_exit = true;
		exit_reason = "fast_absent";
		exit_keep = still_plugged;
		exit_delay_350ms = still_plugged && g_oplus_chg.sv_active;
		ret_info = 0x02;
	} else if (data == VOOC_NOTIFY_TEMP_OVER || data == VOOC_NOTIFY_BTB_TEMP_OVER) {
		rk826_hw_disengage_locked(rk);
		pending_exit = true;
		exit_reason = (data == VOOC_NOTIFY_BTB_TEMP_OVER) ? "btb_temp_over" : "temp_over";
		exit_to_normal = (data == VOOC_NOTIFY_BTB_TEMP_OVER);
		exit_to_warm = (data == VOOC_NOTIFY_TEMP_OVER);
		exit_keep = true;
		exit_delay_350ms = true;
		ret_info = 0x02;
	} else if (data == VOOC_NOTIFY_BAD_CONNECTED || data == VOOC_NOTIFY_DATA_UNKNOWN ||
		   data == VOOC_NOTIFY_ADAPTER_FW_UPDATE) {
		/* Never perform adapter firmware update; cleanly fall back */
		rk826_hw_disengage_locked(rk);
		pending_exit = true;
		exit_reason = "bad_conn_or_fw_skip";
		exit_to_normal = (data == VOOC_NOTIFY_BAD_CONNECTED);
		exit_keep = (data != VOOC_NOTIFY_ADAPTER_FW_UPDATE);
		exit_delay_350ms = true;
		ret_info = 0x02;
	} else {
		rk826_hw_disengage_locked(rk);
		pending_exit = true;
		exit_reason = "unknown_cmd";
		skip_reply = true;
		goto out;
	}

	rk->last_ret_info = ret_info;
	if (!skip_reply) {
		msleep(2);
		rk826_set_data_sleep(rk);
		rk826_reply_mcu(rk, ret_info, OPLUS_DEVICE_TYPE_FOR_VOOC_BQ27541);
	}

out:
	rk826_set_data_active(rk);
	rk826_set_clock_active(rk);
	usleep_range(10000, 11000);
	rk826_set_clock_sleep(rk);
	if (exit_delay_350ms)
		usleep_range(350000, 355000);
	else
		usleep_range(25000, 26000);

	if (dummy_complete)
		rk826_complete_dummy_probe_locked(rk, exit_reason);
	else if (pending_exit)
		rk826_exit_fastchg_locked(rk, exit_reason, exit_to_normal,
					  exit_to_warm, exit_dummy, exit_keep);

	if (rk->switch_mode == OPLUS_SWITCH_VOOC_MODE)
		rk826_eint_register(rk);

	mutex_unlock(&rk->proto_lock);
}

static void rk826_reset_adapter_locked(struct oplus_rk826_dev *rk,
				       const char *reason)
{
	int mp_vbus = 0;

	dev_info(rk->dev, "rk826: resetting adapter via MP2650 suspend (%s)\n",
		 reason);
	rk826_hw_disengage_locked(rk);
	rk->need_adapter_reset = false;
	rk->adapter_reset_tried = true;
	rk->vooc_wait_since_jiffies = 0;

	/*
	 * Stock 4.19 oplus_chg_reset_adapter_work(): suspend MP2650 (~1.2s)
	 * so adapter load drops near 0 mA and a SuperVOOC adapter resets its
	 * handshake state machine for a fresh 0x52 probe without unplugging.
	 */
	oplus_mp2650_suspend_charger(true);
	msleep(1200);
	oplus_mp2650_suspend_charger(false);
	msleep(100);

	if (g_oplus_chg.mp2650_ready)
		mp_vbus = oplus_mp2650_get_vbus_mv();

	if (oplus_chg_is_charging_allowed() && !g_oplus_chg.otg_active &&
	    mp_vbus >= 2500) {
		oplus_mp2650_enable_charging(true);
		rk826_enter_vooc_mode_locked(rk);
		rk->vooc_wait_since_jiffies = jiffies;
	}
}

void oplus_rk826_evaluate_switch(const struct oplus_chg_telemetry *t)
{
	struct oplus_rk826_dev *rk = g_rk826;
	int mp_vbus = 0;
	bool allow_real;
	bool can_probe_base;

	if (!rk || !oplus_enable_svooc)
		return;

	mutex_lock(&rk->proto_lock);

	if (g_oplus_chg.otg_active) {
		if (g_oplus_chg.sv_active || g_oplus_chg.sv_transition_keep ||
		    rk->switch_mode == OPLUS_SWITCH_VOOC_MODE)
			rk826_exit_fastchg_locked(rk, "otg_active", false, false, false, false);
		mutex_unlock(&rk->proto_lock);
		return;
	}

	if (g_oplus_chg.mp2650_ready)
		mp_vbus = oplus_mp2650_get_vbus_mv();

	/*
	 * During 3s 10V->5V transition hold (4.19 check_charger_out_work),
	 * ignore transient VBUS dips until the 3s confirmation work fires.
	 */
	if (g_oplus_chg.sv_transition_keep && !t->usb_present) {
		mutex_unlock(&rk->proto_lock);
		return;
	}

	/* If unplugged, return D+/D- to NORMAL_CHARGER_MODE; debounce transient VBUS glitches */
	if (!t->usb_present && mp_vbus < 2500) {
		if (g_oplus_chg.sv_active && rk->unplug_debounce < 1) {
			rk->unplug_debounce++;
			oplus_chg_kick_monitor_now();
			mutex_unlock(&rk->proto_lock);
			return;
		}
		if (g_oplus_chg.sv_active || rk->dummy_id_pending ||
		    rk->switch_mode == OPLUS_SWITCH_VOOC_MODE)
			rk826_exit_fastchg_locked(rk, "usb_unplug", false, false, false, false);
		/*
		 * Confirmed unplug (sv_transition_keep is already handled above
		 * by check_charger_out_work): immediately clear latched VOOC
		 * states so a quick (<3s) replug cleanly re-runs adapter probe.
		 */
		g_oplus_chg.sv_to_normal = false;
		g_oplus_chg.sv_to_warm = false;
		g_oplus_chg.sv_dummy_started = false;
		rk->last_adapter_id = 0;
		rk->dummy_id_pending = false;
		rk->float_seen_jiffies = 0;
		rk->need_adapter_reset = false;
		rk->adapter_reset_tried = false;
		rk->vooc_probe_exhausted = false;
		rk->vooc_wait_since_jiffies = 0;
		mutex_unlock(&rk->proto_lock);
		return;
	}
	rk->unplug_debounce = 0;

	/* Never disrupt PC USB (SDP / CDP / Type-C PD-SDP) data connection */
	if (t->pc_port_online || t->pd_sdp ||
	    t->usb_type == POWER_SUPPLY_TYPE_USB ||
	    t->usb_type == POWER_SUPPLY_TYPE_USB_CDP ||
	    t->usb_real_type == POWER_SUPPLY_TYPE_USB ||
	    t->usb_real_type == POWER_SUPPLY_TYPE_USB_CDP) {
		if (rk->switch_mode == OPLUS_SWITCH_VOOC_MODE)
			rk826_exit_fastchg_locked(rk, "pc_usb_sdp", false, false, false, false);
		rk->dummy_id_pending = false;
		rk->float_seen_jiffies = 0;
		rk->need_adapter_reset = false;
		rk->adapter_reset_tried = false;
		rk->vooc_probe_exhausted = false;
		rk->vooc_wait_since_jiffies = 0;
		mutex_unlock(&rk->proto_lock);
		return;
	}

	allow_real = rk826_is_allow_fast_chg_real(rk, t);

	/* Already in VOOC/SuperVOOC mode */
	if (rk->switch_mode == OPLUS_SWITCH_VOOC_MODE) {
		if (!g_oplus_chg.sv_active && !g_oplus_chg.sv_ing &&
		    !rk->dummy_id_pending) {
			rk->fastchg_allow = allow_real;
			if (t->usb_vbus_mv >= 7500) {
				dev_info(rk->dev,
					 "rk826: HV PD (%dmV) active while idle in VOOC mode; disengaging\n",
					 t->usb_vbus_mv);
				rk826_hw_disengage_locked(rk);
				rk->vooc_wait_since_jiffies = 0;
				mutex_unlock(&rk->proto_lock);
				return;
			}
			if (!g_oplus_chg.sv_transition_keep &&
			    oplus_chg_is_charging_allowed()) {
				if (!rk->vooc_wait_since_jiffies) {
					rk->vooc_wait_since_jiffies = jiffies;
				} else if (!rk->adapter_reset_tried &&
					   time_after_eq(jiffies,
							 rk->vooc_wait_since_jiffies +
							 msecs_to_jiffies(6000))) {
					/*
					 * Rebooting while plugged in can leave a
					 * SuperVOOC adapter latched in 5V normal
					 * mode until load drops to ~0 mA once.
					 */
					rk826_reset_adapter_locked(rk,
						rk->last_adapter_id ?
						"vooc_wait_timeout" :
						"boot_or_plug_vooc_timeout");
				} else if (rk->adapter_reset_tried &&
					   time_after_eq(jiffies,
							 rk->vooc_wait_since_jiffies +
							 msecs_to_jiffies(10000))) {
					/*
					 * Non-VOOC 5V DCP adapter did not emit
					 * 0x52 even after a single reset: return
					 * D+/D- to AP and sleep MCU until unplug.
					 */
					dev_info(rk->dev,
						 "rk826: no 0x52 after adapter reset; returning to normal mode\n");
					rk826_hw_disengage_locked(rk);
					rk->vooc_probe_exhausted = true;
					rk->vooc_wait_since_jiffies = 0;
				}
			}
		}
		mutex_unlock(&rk->proto_lock);
		return;
	}

	/*
	 * Wait for 3s 10V->5V transition hold to finish before re-entering VOOC
	 * on a recoverable sv_dummy_started drop.
	 */
	if (g_oplus_chg.sv_transition_keep) {
		mutex_unlock(&rk->proto_lock);
		return;
	}

	/*
	 * Give non-PD FLOAT ports a short grace period so PC USB enumeration
	 * can upgrade FLOAT -> SDP before RK826 takes over D+/D-.
	 */
	if (t->usb_real_type == QTI_POWER_SUPPLY_TYPE_USB_FLOAT && !t->pd_active) {
		if (!rk->float_seen_jiffies)
			rk->float_seen_jiffies = jiffies;
		if (time_before(jiffies, rk->float_seen_jiffies + msecs_to_jiffies(1500))) {
			mutex_unlock(&rk->proto_lock);
			return;
		}
	} else {
		rk->float_seen_jiffies = 0;
	}

	can_probe_base = t->valid &&
			 oplus_chg_is_charging_allowed() &&
			 !t->pd_sdp &&
			 !g_oplus_chg.sv_to_normal &&
			 !rk->vooc_probe_exhausted &&
			 t->usb_vbus_mv < 7500 &&
			 (t->usb_type == POWER_SUPPLY_TYPE_USB_DCP ||
			  t->usb_type == POWER_SUPPLY_TYPE_USB_PD ||
			  t->usb_real_type == QTI_POWER_SUPPLY_TYPE_USB_FLOAT);

	if (!can_probe_base) {
		mutex_unlock(&rk->proto_lock);
		return;
	}

	/*
	 * Stock 4.19 is_allow_fast_chg_dummy():
	 * - While latched in sv_dummy_started or sv_to_warm and real fastchg
	 *   conditions are still unmet (e.g. SOC > 90% or battery warm), stay
	 *   in normal 5V charging and preserve the SuperVOOC/VOOC badge.
	 * - Once real fastchg conditions recover (e.g. SOC drops <= 90% or
	 *   battery cools), reset the adapter once to enter real direct charge.
	 */
	if (g_oplus_chg.sv_dummy_started || g_oplus_chg.sv_to_warm) {
		if (!allow_real || rk->adapter_reset_tried) {
			mutex_unlock(&rk->proto_lock);
			return;
		}
		rk->fastchg_allow = true;
		rk826_reset_adapter_locked(rk, g_oplus_chg.sv_to_warm ?
					   "warm_recovery" : "dummy_recovery");
		mutex_unlock(&rk->proto_lock);
		return;
	}

	rk->fastchg_allow = allow_real;
	if (rk->need_adapter_reset) {
		rk826_reset_adapter_locked(rk, "inhibit_release");
	} else {
		dev_info(rk->dev,
			 "rk826: switching D+/D- to VOOC mode (type=%d real=%d pd=%d pd_sdp=%d soc=%d temp=%d vpack=%dmV allow_real=%d)\n",
			 t->usb_type, t->usb_real_type, t->pd_active, t->pd_sdp ? 1 : 0,
			 t->soc, t->temp_deci, t->vpack_mv, allow_real ? 1 : 0);
		rk826_enter_vooc_mode_locked(rk);
		rk->vooc_wait_since_jiffies = jiffies;
	}

	mutex_unlock(&rk->proto_lock);
}

void oplus_rk826_abort_fastchg(const char *reason)
{
	struct oplus_rk826_dev *rk = g_rk826;
	bool keep_transition = false;

	if (!rk)
		return;
	if (reason && (!strcmp(reason, "chg_up_limit") ||
		       !strcmp(reason, "plc_bypass") ||
		       !strcmp(reason, "mmi_disable")))
		keep_transition = true;

	mutex_lock(&rk->proto_lock);
	if (keep_transition) {
		if (g_oplus_chg.sv_active || g_oplus_chg.sv_ing ||
		    g_oplus_chg.sv_dummy_started || rk->dummy_id_pending ||
		    rk->switch_mode == OPLUS_SWITCH_VOOC_MODE) {
			rk->need_adapter_reset = true;
			rk->adapter_reset_tried = false;
			rk->vooc_probe_exhausted = false;
			rk826_exit_fastchg_locked(rk, reason, false, false, false, true);
		}
	} else if (g_oplus_chg.sv_active || g_oplus_chg.sv_transition_keep ||
		   rk->dummy_id_pending ||
		   rk->switch_mode == OPLUS_SWITCH_VOOC_MODE) {
		rk826_exit_fastchg_locked(rk, reason, false, false, false, false);
	}
	mutex_unlock(&rk->proto_lock);
}

int oplus_rk826_dump_summary(char *buf, size_t len)
{
	struct oplus_rk826_dev *rk = g_rk826;

	if (!rk)
		return scnprintf(buf, len, "rk826: not bound\n");

	return scnprintf(buf, len,
		"rk826: bound=1 ver=%u fw_type=%u bits=%u enable=%d max_lvl=%d sw_mode=%d sv_active=%d sv_ing=%d "
		"to_norm=%d to_warm=%d dummy=%d keep=%d allow=%d rst_tried=%d exh=%d adapter_id=0x%02x last_rx=0x%02x last_ret=%d irqs=%u wdt=%u\n",
		rk->vooc_version, rk->vooc_fw_type, rk->reply_bits,
		oplus_enable_svooc ? 1 : 0, oplus_svooc_max_lvl, rk->switch_mode,
		g_oplus_chg.sv_active ? 1 : 0, g_oplus_chg.sv_ing ? 1 : 0,
		g_oplus_chg.sv_to_normal ? 1 : 0, g_oplus_chg.sv_to_warm ? 1 : 0,
		g_oplus_chg.sv_dummy_started ? 1 : 0, g_oplus_chg.sv_transition_keep ? 1 : 0,
		rk->fastchg_allow ? 1 : 0, rk->adapter_reset_tried ? 1 : 0,
		rk->vooc_probe_exhausted ? 1 : 0,
		rk->last_adapter_id, rk->last_rx_data, rk->last_ret_info,
		rk->irq_count, rk->wdt_expire_count);
}

static int oplus_rk826_parse_dt(struct oplus_rk826_dev *rk)
{
	struct device_node *np = rk->dev->of_node;

	rk->switch1_gpio = of_get_named_gpio(np, "qcom,charging_switch1-gpio", 0);
	rk->switch1_ctr1_gpio = of_get_named_gpio(np, "qcom,charging_switch1_ctr1-gpio", 0);
	rk->reset_gpio = of_get_named_gpio(np, "qcom,charging_reset-gpio", 0);
	rk->clock_gpio = of_get_named_gpio(np, "qcom,charging_clock-gpio", 0);
	rk->data_gpio = of_get_named_gpio(np, "qcom,charging_data-gpio", 0);
	rk->asic_id_gpio = of_get_named_gpio(np, "qcom,vooc_asic_id-gpio", 0);

	if (rk->switch1_gpio == -EPROBE_DEFER || rk->reset_gpio == -EPROBE_DEFER ||
	    rk->clock_gpio == -EPROBE_DEFER || rk->data_gpio == -EPROBE_DEFER)
		return -EPROBE_DEFER;

	if (!gpio_is_valid(rk->switch1_gpio) || !gpio_is_valid(rk->reset_gpio) ||
	    !gpio_is_valid(rk->clock_gpio) || !gpio_is_valid(rk->data_gpio)) {
		dev_err(rk->dev, "rk826: missing required DT GPIOs\n");
		return -EINVAL;
	}

	if (devm_gpio_request(rk->dev, rk->switch1_gpio, "oplus-vooc-sw1") ||
	    devm_gpio_request(rk->dev, rk->reset_gpio, "oplus-vooc-rst") ||
	    devm_gpio_request(rk->dev, rk->clock_gpio, "oplus-vooc-clk") ||
	    devm_gpio_request(rk->dev, rk->data_gpio, "oplus-vooc-data")) {
		dev_err(rk->dev, "rk826: failed to request required GPIOs\n");
		return -EBUSY;
	}

	if (gpio_is_valid(rk->switch1_ctr1_gpio)) {
		if (devm_gpio_request(rk->dev, rk->switch1_ctr1_gpio, "oplus-vooc-sw1-ctr1"))
			rk->switch1_ctr1_gpio = -EINVAL;
		else
			gpio_direction_output(rk->switch1_ctr1_gpio, 0);
	}

	rk->chargerid_switch_gpio = -EINVAL;
	rk->chargerid_switch_gpio_pvt = -EINVAL;
	{
		struct device_node *smb5_np = of_find_compatible_node(NULL, NULL, "qcom,qpnp-smb5");

		if (smb5_np) {
			rk->chargerid_switch_gpio = of_get_named_gpio(smb5_np, "qcom,chargerid_switch-gpio", 0);
			rk->chargerid_switch_gpio_pvt = of_get_named_gpio(smb5_np, "qcom,chargerid_switch-gpio-pvt", 0);
			of_node_put(smb5_np);
		}
		if (gpio_is_valid(rk->chargerid_switch_gpio)) {
			int rc = devm_gpio_request_one(rk->dev, rk->chargerid_switch_gpio,
						       GPIOF_OUT_INIT_LOW, "oplus_chargerid_switch");
			if (rc) {
				dev_warn(rk->dev, "rk826: chargerid_switch gpio %d request failed: %d\n",
					 rk->chargerid_switch_gpio, rc);
				rk->chargerid_switch_gpio = -EINVAL;
			} else {
				dev_info(rk->dev, "rk826: wired chargerid_switch gpio=%d\n",
					 rk->chargerid_switch_gpio);
			}
		}
		if (gpio_is_valid(rk->chargerid_switch_gpio_pvt)) {
			int rc = devm_gpio_request_one(rk->dev, rk->chargerid_switch_gpio_pvt,
						       GPIOF_OUT_INIT_LOW, "oplus_chargerid_switch_pvt");
			if (rc) {
				dev_warn(rk->dev, "rk826: chargerid_switch_pvt gpio %d request failed: %d\n",
					 rk->chargerid_switch_gpio_pvt, rc);
				rk->chargerid_switch_gpio_pvt = -EINVAL;
			} else {
				dev_info(rk->dev, "rk826: wired chargerid_switch_pvt gpio=%d\n",
					 rk->chargerid_switch_gpio_pvt);
			}
		}
	}

	rk->pinctrl = devm_pinctrl_get(rk->dev);
	if (!IS_ERR_OR_NULL(rk->pinctrl)) {
		rk->sw_act = pinctrl_lookup_state(rk->pinctrl, "switch1_act_switch3_act");
		rk->sw_sleep = pinctrl_lookup_state(rk->pinctrl, "switch1_sleep_switch3_sleep");
		rk->clk_act = pinctrl_lookup_state(rk->pinctrl, "clock_active");
		rk->clk_sleep = pinctrl_lookup_state(rk->pinctrl, "clock_sleep");
		rk->data_act = pinctrl_lookup_state(rk->pinctrl, "data_active");
		rk->data_sleep = pinctrl_lookup_state(rk->pinctrl, "data_sleep");
		rk->rst_act = pinctrl_lookup_state(rk->pinctrl, "reset_active");
		rk->rst_sleep = pinctrl_lookup_state(rk->pinctrl, "reset_sleep");
	}

	if (of_property_read_u32(np, "qcom,vooc_reply_mcu_bits", &rk->reply_bits))
		rk->reply_bits = 4;
	if (of_property_read_u32(np, "qcom,vooc-version", &rk->vooc_version))
		rk->vooc_version = (rk->reply_bits == 7) ? 5 : 0;
	if (of_property_read_u32(np, "qcom,vooc-fw-type", &rk->vooc_fw_type))
		rk->vooc_fw_type = 0;
	if (of_property_read_u32(np, "qcom,vooc-low-temp", &rk->low_temp))
		rk->low_temp = OPLUS_VOOC_ALLOW_TEMP_MIN_DECI;
	if (of_property_read_u32(np, "qcom,vooc-high-temp", &rk->high_temp))
		rk->high_temp = OPLUS_VOOC_ALLOW_TEMP_MAX_DECI;
	if (of_property_read_s32(np, "qcom,vooc_batt_over_low_temp", &rk->over_low_temp))
		rk->over_low_temp = rk->low_temp - 5;
	if (of_property_read_s32(np, "qcom,vooc_batt_over_high_temp", &rk->over_high_temp))
		rk->over_high_temp = rk->high_temp;
	if (of_property_read_u32(np, "qcom,vooc-normal-high-temp", &rk->normal_high_temp))
		rk->normal_high_temp = OPLUS_VOOC_NORMAL_HIGH_TEMP_DECI;
	if (of_property_read_u32(np, "qcom,vooc-low-soc", &rk->low_soc))
		rk->low_soc = OPLUS_VOOC_ALLOW_SOC_MIN;
	if (of_property_read_u32(np, "qcom,vooc-high-soc", &rk->high_soc))
		rk->high_soc = OPLUS_VOOC_ALLOW_SOC_MAX;
	if (of_property_read_u32(np, "qcom,vooc_strategy_normal_current", &rk->strategy_normal_cur))
		rk->strategy_normal_cur = (rk->reply_bits == 7) ? 12 : 6;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_batt_high_temp0", &rk->strategy_ht0))
		rk->strategy_ht0 = 400;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_batt_high_temp1", &rk->strategy_ht1))
		rk->strategy_ht1 = 420;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_batt_high_temp2", &rk->strategy_ht2))
		rk->strategy_ht2 = 430;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_batt_low_temp0", &rk->strategy_lt0))
		rk->strategy_lt0 = 390;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_batt_low_temp1", &rk->strategy_lt1))
		rk->strategy_lt1 = 410;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_batt_low_temp2", &rk->strategy_lt2))
		rk->strategy_lt2 = 420;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_high_current0", &rk->strategy_hc0))
		rk->strategy_hc0 = 9;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_high_current1", &rk->strategy_hc1))
		rk->strategy_hc1 = 7;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_high_current2", &rk->strategy_hc2))
		rk->strategy_hc2 = 5;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_low_current0", &rk->strategy_lc0))
		rk->strategy_lc0 = rk->strategy_normal_cur;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_low_current1", &rk->strategy_lc1))
		rk->strategy_lc1 = 9;
	if (of_property_read_u32(np, "qcom,vooc_strategy1_low_current2", &rk->strategy_lc2))
		rk->strategy_lc2 = 7;
	if (of_property_read_u32(np, "qcom,vooc_project", &g_oplus_chg.vooc_project)) {
		struct device_node *smb5_np = of_find_compatible_node(NULL, NULL, "qcom,qpnp-smb5");

		if (!smb5_np || of_property_read_u32(smb5_np, "qcom,vooc_project", &g_oplus_chg.vooc_project))
			g_oplus_chg.vooc_project = OPLUS_VOOC_PROJECT_65W_2S;
		if (smb5_np)
			of_node_put(smb5_np);
	}

	rk->data_irq = gpio_to_irq(rk->data_gpio);
	return 0;
}

static int oplus_rk826_probe(struct i2c_client *client,
			   const struct i2c_device_id *id)
{
	struct oplus_rk826_dev *rk;
	int ret;

	rk = devm_kzalloc(&client->dev, sizeof(*rk), GFP_KERNEL);
	if (!rk)
		return -ENOMEM;

	rk->client = client;
	rk->dev = &client->dev;
	mutex_init(&rk->pinctrl_lock);
	mutex_init(&rk->proto_lock);
	INIT_WORK(&rk->fastchg_work, rk826_fastchg_work_fn);
	INIT_WORK(&rk->wdt_work, rk826_wdt_work_fn);
	INIT_DELAYED_WORK(&rk->check_charger_out_work, rk826_check_charger_out_work_fn);
	timer_setup(&rk->wdt_timer, rk826_wdt_timer_cb, 0);
	i2c_set_clientdata(client, rk);

	ret = oplus_rk826_parse_dt(rk);
	if (ret)
		return ret;

	rk->is_power_on = true;
	rk->ws = wakeup_source_register(rk->dev, "oplus_rk826_ws");

	/* Safe idle state: D+/D- on AP, clock high, data input */
	rk826_set_switch_mode(rk, OPLUS_SWITCH_NORMAL_MODE);
	rk826_set_clock_sleep(rk);
	rk826_set_data_active(rk);

	g_rk826 = rk;
	g_oplus_chg.rk826_ready = true;

	dev_info(&client->dev,
		 "rk826 probed cleanly (ver=%u fw_type=%u bits=%u irq=%d fw_update=disabled)\n",
		 rk->vooc_version, rk->vooc_fw_type, rk->reply_bits, rk->data_irq);
	oplus_chg_kick_monitor_now();
	return 0;
}

static int oplus_rk826_remove(struct i2c_client *client)
{
	struct oplus_rk826_dev *rk = i2c_get_clientdata(client);

	if (rk) {
		oplus_rk826_abort_fastchg("module_remove");
		rk826_eint_unregister(rk);
		del_timer_sync(&rk->wdt_timer);
		cancel_delayed_work_sync(&rk->check_charger_out_work);
		cancel_work_sync(&rk->fastchg_work);
		cancel_work_sync(&rk->wdt_work);
		if (rk->ws)
			wakeup_source_unregister(rk->ws);
	}
	g_oplus_chg.rk826_ready = false;
	g_rk826 = NULL;
	return 0;
}

static void oplus_rk826_shutdown(struct i2c_client *client)
{
	oplus_rk826_abort_fastchg("system_shutdown");
}

static const struct of_device_id oplus_rk826_of_match[] = {
	{ .compatible = "oplus,rk826-fastcg" },
	{ }
};
MODULE_DEVICE_TABLE(of, oplus_rk826_of_match);

static const struct i2c_device_id oplus_rk826_id[] = {
	{ "rk826-fastcg", 0 },
	{ }
};
MODULE_DEVICE_TABLE(i2c, oplus_rk826_id);

static struct i2c_driver oplus_rk826_driver = {
	.driver = {
		.name = "oplus-rk826-fastcg",
		.of_match_table = oplus_rk826_of_match,
	},
	.probe = oplus_rk826_probe,
	.remove = oplus_rk826_remove,
	.shutdown = oplus_rk826_shutdown,
	.id_table = oplus_rk826_id,
};

int oplus_rk826_init(void)
{
	return i2c_add_driver(&oplus_rk826_driver);
}

void oplus_rk826_exit(void)
{
	i2c_del_driver(&oplus_rk826_driver);
}
