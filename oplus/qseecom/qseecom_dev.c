// SPDX-License-Identifier: GPL-2.0-only
/*
 * r47 scoped port of the Qualcomm legacy QSEECOM userspace interface.
 *
 * This is not a wholesale import of the 4.19 vendor driver.  It implements
 * the daemon-facing transport ABI on top of the scoped QSEE SCM adapter,
 * qtee shared-memory bridge and reserved-CMA dma-buf exporters.  Optional
 * PFK/ICE/msm-bus/SMCInvoke functionality is deliberately rejected.
 */
#define pr_fmt(fmt) "QSEECOM: %s: " fmt, __func__

#include <linux/atomic.h>
#include <linux/cdev.h>
#include <linux/compat.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/dma-buf.h>
#include <linux/dma-mapping.h>
#include <linux/err.h>
#include <linux/elf.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/pm_wakeup.h>
#include <linux/refcount.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/suspend.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <asm/cacheflush.h>
#include <asm/unaligned.h>

#include <linux/qseecom.h>
#include <soc/qcom/qseecomi.h>
#include <soc/qcom/secure_buffer.h>
#include <soc/qcom/sm8250_vendor_scm.h>
#include "qseecom_mem.h"

#define QSEECOM_DEV			"qseecom"
#define QSEECOM_STATE_NOT_READY		0
#define QSEECOM_STATE_READY		2
#define QSEOS_VERSION_14		0x14
#define QSEEE_VERSION_00		0x400000
#define QSEE_VERSION_40			0x1000000
#define PHY_ADDR_4G			(1ULL << 32)
#define QSEECOM_SCM_EBUSY_WAIT_MS	30
#define QSEECOM_SCM_EBUSY_MAX_RETRY	67
#define QSEECOM_SUSPEND_WAIT_MS		1000
#define FEATURE_ID_WHITELIST		15
#define MAKE_WHITELIST_VERSION(major, minor, patch) \
	(((major & 0x3ff) << 22) | ((minor & 0x3ff) << 12) | ((patch) & 0xfff))
#define ION_FLAG_SECURE_R47		BIT(31)
#define SGLISTINFO_TABLE_SIZE	(sizeof(struct sglist_info) * MAX_ION_FD)

struct sglist_info {
	u32 indexAndFlags;
	u32 sizeOrCount;
};

#define SGLISTINFO_SET_INDEX_FLAG(c, s, i) \
	((u32)((((c) & 1) << 31) | (((s) & 1) << 30) | ((i) & 0x3fffffff)))

struct qseecom_buf {
	bool cpu_owned;
	bool phys_only;
	bool has_shmbridge;
	u64 shmbridge_handle;
	struct dma_buf *dmabuf;
	struct dma_buf_attachment *attach;
	struct sg_table *sgt;
	struct dma_buf_map map;
	u8 *vaddr;
	phys_addr_t phys;
	size_t len;
};

struct qseecom_registered_listener {
	struct list_head list;
	refcount_t refs;
	u32 id;
	unsigned long user_base;
	size_t user_len;
	struct qseecom_buf buf;
	wait_queue_head_t rcv_wq;
	wait_queue_head_t block_wq;
	int rcv_req;
	int send_resp;
	int abort;
	bool in_use;
	struct qtee_shm sg_shm;
	struct sglist_info *sginfo;
	u32 sgcount;
	struct qseecom_buf modfds[MAX_ION_FD];
	u8 *modfd_slots[MAX_ION_FD];
	u32 modfd_width;
};

struct qseecom_registered_app {
	struct list_head list;
	u32 app_id;
	u32 refcnt;
	u32 arch;
	char name[MAX_APP_NAME_SIZE];
	bool preloaded;
	bool app_blocked;
};

struct qseecom_control {
	struct list_head listeners;
	struct mutex listener_lock;
	struct list_head apps;
	spinlock_t apps_lock;
	struct mutex app_lock;
	struct mutex app_lifecycle_lock;
	wait_queue_head_t send_resp_wq;
	wait_queue_head_t app_block_wq;
	u32 app_block_ref_cnt;
	struct wakeup_source *txn_ws;
	spinlock_t txn_lock;
	atomic_t active_txns;
	atomic_t suspending;
	wait_queue_head_t idle_wq;
	struct notifier_block pm_nb;
	bool pm_nb_registered;
	atomic_t state;
	u32 qsee_version;
	u32 qseos_version;
	u32 reentrancy;
	bool whitelist;
	bool smcinvoke;
	bool appsbl_qseecom;
	bool no_clock_support;
	struct device *dev;
	struct class *class;
	struct cdev cdev;
	bool cdev_added;
	dev_t devno;
	struct device *chrdev;
	u64 bridge_handles[QSEECOM_MEM_NR];
};

struct qseecom_dev_handle {
	enum { QSEE_CLIENT_NONE = 0, QSEE_CLIENT_APP, QSEE_CLIENT_LISTENER } type;
	struct mutex client_lock;
	int abort;
	wait_queue_head_t abort_wq;
	atomic_t ioctl_count;
	u32 listener_id;
	u32 app_id;
	u32 app_arch;
	char app_name[MAX_APP_NAME_SIZE];
	unsigned long user_sb_base;
	struct qseecom_buf sb;
	struct qtee_shm sg_shm;
	struct sglist_info *sginfo;
	u32 sgcount;
};

static struct qseecom_control qseecom;
static DEFINE_MUTEX(qseecom_publish_lock);

static struct qseecom_registered_app *qseecom_find_app_nolock(const char *name);

/*
 * Keep system suspend/freezing out of active TA/listener transactions.
 * Userspace ioctls that initiate TZ work take a wakeup source before entering
 * SCM/listener round-trips; PM_SUSPEND_PREPARE drains in-flight transactions
 * or aborts suspend cleanly instead of letting freeze_processes() tear an
 * in-flight listener handoff.
 */
static int qseecom_txn_enter(bool interruptible)
{
	for (;;) {
		if (interruptible && atomic_read(&qseecom.suspending)) {
			if (wait_event_interruptible(qseecom.idle_wq,
					!atomic_read(&qseecom.suspending)))
				return -ERESTARTSYS;
		}

		spin_lock(&qseecom.txn_lock);
		if (!interruptible || !atomic_read(&qseecom.suspending)) {
			if (atomic_inc_return(&qseecom.active_txns) == 1 &&
			    qseecom.txn_ws)
				__pm_stay_awake(qseecom.txn_ws);
			spin_unlock(&qseecom.txn_lock);
			return 0;
		}
		spin_unlock(&qseecom.txn_lock);
	}
}

static void qseecom_txn_exit(void)
{
	bool became_idle = false;

	spin_lock(&qseecom.txn_lock);
	if (atomic_dec_and_test(&qseecom.active_txns)) {
		if (qseecom.txn_ws)
			__pm_relax(qseecom.txn_ws);
		became_idle = true;
	}
	spin_unlock(&qseecom.txn_lock);

	if (became_idle)
		wake_up_all(&qseecom.idle_wq);
}

static int qseecom_pm_notifier(struct notifier_block *nb,
			       unsigned long event, void *unused)
{
	int pending;

	switch (event) {
	case PM_SUSPEND_PREPARE:
		spin_lock(&qseecom.txn_lock);
		atomic_set(&qseecom.suspending, 1);
		pending = atomic_read(&qseecom.active_txns);
		spin_unlock(&qseecom.txn_lock);

		if (pending > 0 &&
		    !wait_event_timeout(qseecom.idle_wq,
					atomic_read(&qseecom.active_txns) == 0,
					msecs_to_jiffies(QSEECOM_SUSPEND_WAIT_MS))) {
			spin_lock(&qseecom.txn_lock);
			atomic_set(&qseecom.suspending, 0);
			spin_unlock(&qseecom.txn_lock);
			wake_up_all(&qseecom.idle_wq);
			pr_warn("aborting suspend: %d active TZ transaction(s)\n",
				atomic_read(&qseecom.active_txns));
			return NOTIFY_BAD;
		}
		return NOTIFY_OK;

	case PM_POST_SUSPEND:
		spin_lock(&qseecom.txn_lock);
		atomic_set(&qseecom.suspending, 0);
		spin_unlock(&qseecom.txn_lock);
		wake_up_all(&qseecom.idle_wq);
		return NOTIFY_OK;

	default:
		return NOTIFY_DONE;
	}
}

/*
 * Enforce QSEE reentrancy phase 1/2 ordering: OS-level TZ scheduler commands
 * must not race a blocked TA awaiting a listener reply.  Caller holds app_lock
 * (and must not hold listener_lock).
 */
static int qseecom_wait_no_app_blocked_locked(bool killable)
{
	int ret;

	if (!qseecom.reentrancy || qseecom.reentrancy >= 3)
		return 0;

	while (qseecom.app_block_ref_cnt > 0) {
		mutex_unlock(&qseecom.app_lock);
		if (killable)
			ret = wait_event_killable(qseecom.app_block_wq,
					READ_ONCE(qseecom.app_block_ref_cnt) == 0);
		else {
			wait_event(qseecom.app_block_wq,
				   READ_ONCE(qseecom.app_block_ref_cnt) == 0);
			ret = 0;
		}
		mutex_lock(&qseecom.app_lock);
		if (ret)
			return -ERESTARTSYS;
	}
	return 0;
}

static struct qseecom_registered_app *qseecom_lookup_registered_app(
		struct qseecom_dev_handle *data)
{
	struct qseecom_registered_app *app;
	unsigned long flags;

	if (!data || !data->app_id || !data->app_name[0])
		return NULL;
	spin_lock_irqsave(&qseecom.apps_lock, flags);
	app = qseecom_find_app_nolock(data->app_name);
	if (app && app->app_id != data->app_id)
		app = NULL;
	spin_unlock_irqrestore(&qseecom.apps_lock, flags);
	return app;
}

static int qseecom_wait_app_unblocked_locked(struct qseecom_registered_app *app)
{
	int ret;

	if (!qseecom.reentrancy)
		return 0;

	while ((app && READ_ONCE(app->app_blocked)) ||
	       READ_ONCE(qseecom.app_block_ref_cnt) > 1) {
		mutex_unlock(&qseecom.app_lock);
		ret = wait_event_killable(qseecom.app_block_wq,
				(!app || !READ_ONCE(app->app_blocked)) &&
				READ_ONCE(qseecom.app_block_ref_cnt) <= 1);
		mutex_lock(&qseecom.app_lock);
		if (ret)
			return -ERESTARTSYS;
	}
	return 0;
}

/*
 * Vendor SCM module transport.  It maps TZ status -1 to -EIO and -4 to
 * -EOPNOTSUPP, where vendor 4.19 returned -EOPNOTSUPP and -EINVAL; restore
 * the 4.19 values so the smcinvoke-listener fallback keeps its semantics.
 */
static int qseecom_scm_call2_noretry(u32 smc_id, struct qseecom_scm_desc *desc)
{
	int ret = qcom_scm_qseecom_call(smc_id, desc, false);

	switch (ret) {
	case -EIO:
		return -EOPNOTSUPP;
	case -EOPNOTSUPP:
		return -EINVAL;
	default:
		return ret;
	}
}

static int qseecom_scm_call2_locked(u32 smc_id, struct qseecom_scm_desc *desc,
				    bool yield_lock)
{
	int ret, retry_count = 0;

	switch (smc_id) {
	case TZ_OS_REGISTER_LISTENER_SMCINVOKE_ID:
	case TZ_OS_REGISTER_LISTENER_ID:
		pr_info_once("first listener registration SCM attempt comm=%s fnid=%#x\n",
			     current->comm, smc_id);
		break;
	case TZ_OS_LISTENER_RESPONSE_HANDLER_ID:
	case TZ_OS_LISTENER_RESPONSE_HANDLER_WITH_WHITELIST_ID:
		pr_info_once("first listener response SCM attempt comm=%s fnid=%#x\n",
			     current->comm, smc_id);
		break;
	case TZ_OS_APP_LOOKUP_ID:
		pr_info_once("first TA lookup SCM attempt comm=%s fnid=%#x\n",
			     current->comm, smc_id);
		break;
	case TZ_APP_QSAPP_SEND_DATA_ID:
	case TZ_APP_QSAPP_SEND_DATA_WITH_WHITELIST_ID:
		pr_info_once("first TA send SCM attempt comm=%s fnid=%#x\n",
			     current->comm, smc_id);
		break;
	case TZ_APP_GPAPP_OPEN_SESSION_ID:
	case TZ_APP_GPAPP_OPEN_SESSION_WITH_WHITELIST_ID:
		pr_info_once("first GP TA open session SCM attempt comm=%s fnid=%#x\n",
			     current->comm, smc_id);
		break;
	}

	do {
		ret = qseecom_scm_call2_noretry(smc_id, desc);
		if (ret == -EBUSY) {
			if (yield_lock)
				mutex_unlock(&qseecom.app_lock);
			msleep(QSEECOM_SCM_EBUSY_WAIT_MS);
			if (yield_lock)
				mutex_lock(&qseecom.app_lock);
		}
		if (retry_count == 33)
			pr_warn("secure world busy for over one second\n");
	} while (ret == -EBUSY && retry_count++ < QSEECOM_SCM_EBUSY_MAX_RETRY);
	return ret;
}

static void *qseecom_tzbuf_alloc(size_t size, phys_addr_t *pa, struct qtee_shm *shm)
{
	int ret = qtee_shmbridge_allocate_shm(PAGE_ALIGN(size), shm);

	if (ret)
		return NULL;
	*pa = shm->paddr;
	return shm->vaddr;
}

/*
 * Invoke QSEE.  req_buf starts with the QSEOS command id; resp receives the
 * three secure return words.  app_lock must be held by callers of TZ scheduler
 * commands so a TA/listener transaction is not interleaved with another one.
 */
static int qseecom_scm_call(u32 svc_id, u32 tz_cmd_id, const void *req_buf,
			    size_t cmd_len, void *resp_buf)
{
	struct qseecom_command_scm_resp *scm_resp = resp_buf;
	struct qseecom_scm_desc desc = {0};
	u32 qseos_cmd_id = req_buf ? *(u32 *)req_buf : 0;
	bool yield_lock = svc_id != SCM_SVC_TZSCHEDULER ||
		(qseos_cmd_id != QSEOS_REGISTER_LISTENER &&
		 qseos_cmd_id != QSEOS_DEREGISTER_LISTENER);
	u32 smc_id = 0;
	int ret = 0;
	phys_addr_t pa;
	struct qtee_shm shm = {0};
	void *tzbuf;

	if (!req_buf || !resp_buf)
		return -EINVAL;

	switch (svc_id) {
	case SCM_SVC_INFO:
		if (tz_cmd_id != 3)
			return -EINVAL;
		smc_id = TZ_INFO_GET_FEATURE_VERSION_ID;
		desc.arginfo = TZ_INFO_GET_FEATURE_VERSION_ID_PARAM_ID;
		desc.args[0] = *(u32 *)req_buf;
		ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
		break;
	case SCM_SVC_TZSCHEDULER:
		switch (qseos_cmd_id) {
		case QSEOS_APP_START_COMMAND: {
			const struct qseecom_load_app_64bit_ireq *r64 = req_buf;
			const struct qseecom_load_app_ireq *r32 = req_buf;

			smc_id = TZ_OS_APP_START_ID;
			desc.arginfo = TZ_OS_APP_START_ID_PARAM_ID;
			if (qseecom.qsee_version < QSEE_VERSION_40) {
				desc.args[0] = r32->mdt_len;
				desc.args[1] = r32->img_len;
				desc.args[2] = r32->phy_addr;
			} else {
				desc.args[0] = r64->mdt_len;
				desc.args[1] = r64->img_len;
				desc.args[2] = r64->phy_addr;
			}
			ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
			break;
		}
		case QSEOS_APP_SHUTDOWN_COMMAND: {
			const struct qseecom_unload_app_ireq *r = req_buf;

			smc_id = TZ_OS_APP_SHUTDOWN_ID;
			desc.arginfo = TZ_OS_APP_SHUTDOWN_ID_PARAM_ID;
			desc.args[0] = r->app_id;
			ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
			break;
		}
		case QSEOS_APP_LOOKUP_COMMAND: {
			const struct qseecom_check_app_ireq *r = req_buf;
			u32 len = PAGE_ALIGN(sizeof(r->app_name));

			tzbuf = qseecom_tzbuf_alloc(len, &pa, &shm);
			if (!tzbuf)
				return -ENOMEM;
			strlcpy(tzbuf, r->app_name, sizeof(r->app_name));
			qtee_shmbridge_flush_shm_buf(&shm);
			smc_id = TZ_OS_APP_LOOKUP_ID;
			desc.arginfo = TZ_OS_APP_LOOKUP_ID_PARAM_ID;
			desc.args[0] = pa;
			desc.args[1] = strlen(r->app_name);
			ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
			qtee_shmbridge_free_shm(&shm);
			break;
		}
		case QSEOS_REGISTER_LISTENER: {
			const struct qseecom_register_listener_64bit_ireq *r64 = req_buf;
			const struct qseecom_register_listener_ireq *r32 = req_buf;

			desc.arginfo = TZ_OS_REGISTER_LISTENER_ID_PARAM_ID;
			if (qseecom.qsee_version < QSEE_VERSION_40) {
				desc.args[0] = r32->listener_id;
				desc.args[1] = r32->sb_ptr;
				desc.args[2] = r32->sb_len;
			} else {
				desc.args[0] = r64->listener_id;
				desc.args[1] = r64->sb_ptr;
				desc.args[2] = r64->sb_len;
			}
			qseecom.smcinvoke = true;
			smc_id = TZ_OS_REGISTER_LISTENER_SMCINVOKE_ID;
			ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
			if (ret == -EOPNOTSUPP) {
				qseecom.smcinvoke = false;
				smc_id = TZ_OS_REGISTER_LISTENER_ID;
				ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
			}
			break;
		}
		case QSEOS_DEREGISTER_LISTENER: {
			const struct qseecom_unregister_listener_ireq *r = req_buf;

			smc_id = TZ_OS_DEREGISTER_LISTENER_ID;
			desc.arginfo = TZ_OS_DEREGISTER_LISTENER_ID_PARAM_ID;
			desc.args[0] = r->listener_id;
			ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
			break;
		}
		case QSEOS_LISTENER_DATA_RSP_COMMAND:
		case QSEOS_LISTENER_DATA_RSP_COMMAND_WHITELIST: {
			const struct qseecom_client_listener_data_64bit_irsp *r64 = req_buf;
			const struct qseecom_client_listener_data_irsp *r32 = req_buf;

			if (qseos_cmd_id == QSEOS_LISTENER_DATA_RSP_COMMAND_WHITELIST) {
				smc_id = TZ_OS_LISTENER_RESPONSE_HANDLER_WITH_WHITELIST_ID;
				desc.arginfo = TZ_OS_LISTENER_RESPONSE_HANDLER_WITH_WHITELIST_PARAM_ID;
				if (qseecom.qsee_version < QSEE_VERSION_40) {
					desc.args[0] = r32->listener_id;
					desc.args[1] = r32->status;
					desc.args[2] = r32->sglistinfo_ptr;
					desc.args[3] = r32->sglistinfo_len;
				} else {
					desc.args[0] = r64->listener_id;
					desc.args[1] = r64->status;
					desc.args[2] = r64->sglistinfo_ptr;
					desc.args[3] = r64->sglistinfo_len;
				}
			} else {
				smc_id = TZ_OS_LISTENER_RESPONSE_HANDLER_ID;
				desc.arginfo = TZ_OS_LISTENER_RESPONSE_HANDLER_ID_PARAM_ID;
				desc.args[0] = qseecom.qsee_version < QSEE_VERSION_40 ?
					r32->listener_id : r64->listener_id;
				desc.args[1] = qseecom.qsee_version < QSEE_VERSION_40 ?
					r32->status : r64->status;
			}
			ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
			break;
		}
		case QSEOS_CLIENT_SEND_DATA_COMMAND:
		case QSEOS_CLIENT_SEND_DATA_COMMAND_WHITELIST: {
			const struct qseecom_client_send_data_64bit_ireq *r64 = req_buf;
			const struct qseecom_client_send_data_ireq *r32 = req_buf;
			bool wl = qseos_cmd_id == QSEOS_CLIENT_SEND_DATA_COMMAND_WHITELIST;

			smc_id = wl ? TZ_APP_QSAPP_SEND_DATA_WITH_WHITELIST_ID :
				TZ_APP_QSAPP_SEND_DATA_ID;
			desc.arginfo = wl ? TZ_APP_QSAPP_SEND_DATA_WITH_WHITELIST_ID_PARAM_ID :
				TZ_APP_QSAPP_SEND_DATA_ID_PARAM_ID;
			if (qseecom.qsee_version < QSEE_VERSION_40) {
				desc.args[0] = r32->app_id;
				desc.args[1] = r32->req_ptr;
				desc.args[2] = r32->req_len;
				desc.args[3] = r32->rsp_ptr;
				desc.args[4] = r32->rsp_len;
				if (wl) {
					desc.args[5] = r32->sglistinfo_ptr;
					desc.args[6] = r32->sglistinfo_len;
				}
			} else {
				desc.args[0] = r64->app_id;
				desc.args[1] = r64->req_ptr;
				desc.args[2] = r64->req_len;
				desc.args[3] = r64->rsp_ptr;
				desc.args[4] = r64->rsp_len;
				if (wl) {
					desc.args[5] = r64->sglistinfo_ptr;
					desc.args[6] = r64->sglistinfo_len;
				}
			}
			ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
			break;
		}
		case QSEOS_TEE_OPEN_SESSION:
		case QSEOS_TEE_OPEN_SESSION_WHITELIST:
		case QSEOS_TEE_INVOKE_COMMAND:
		case QSEOS_TEE_INVOKE_COMMAND_WHITELIST:
		case QSEOS_TEE_CLOSE_SESSION:
		case QSEOS_TEE_REQUEST_CANCELLATION: {
			const struct qseecom_qteec_64bit_ireq *r64 = req_buf;
			const struct qseecom_qteec_ireq *r32 = req_buf;
			bool wl = false;

			switch (qseos_cmd_id) {
			case QSEOS_TEE_OPEN_SESSION:
				smc_id = TZ_APP_GPAPP_OPEN_SESSION_ID;
				desc.arginfo = TZ_APP_GPAPP_OPEN_SESSION_ID_PARAM_ID;
				break;
			case QSEOS_TEE_OPEN_SESSION_WHITELIST:
				smc_id = TZ_APP_GPAPP_OPEN_SESSION_WITH_WHITELIST_ID;
				desc.arginfo = TZ_APP_GPAPP_OPEN_SESSION_WITH_WHITELIST_ID_PARAM_ID;
				wl = true;
				break;
			case QSEOS_TEE_INVOKE_COMMAND:
				smc_id = TZ_APP_GPAPP_INVOKE_COMMAND_ID;
				desc.arginfo = TZ_APP_GPAPP_INVOKE_COMMAND_ID_PARAM_ID;
				break;
			case QSEOS_TEE_INVOKE_COMMAND_WHITELIST:
				smc_id = TZ_APP_GPAPP_INVOKE_COMMAND_WITH_WHITELIST_ID;
				desc.arginfo = TZ_APP_GPAPP_INVOKE_COMMAND_WITH_WHITELIST_ID_PARAM_ID;
				wl = true;
				break;
			case QSEOS_TEE_CLOSE_SESSION:
				smc_id = TZ_APP_GPAPP_CLOSE_SESSION_ID;
				desc.arginfo = TZ_APP_GPAPP_CLOSE_SESSION_ID_PARAM_ID;
				break;
			default:
				smc_id = TZ_APP_GPAPP_REQUEST_CANCELLATION_ID;
				desc.arginfo = TZ_APP_GPAPP_REQUEST_CANCELLATION_ID_PARAM_ID;
				break;
			}
			if (qseecom.qsee_version < QSEE_VERSION_40) {
				desc.args[0] = r32->app_id;
				desc.args[1] = r32->req_ptr;
				desc.args[2] = r32->req_len;
				desc.args[3] = r32->resp_ptr;
				desc.args[4] = r32->resp_len;
				if (wl) {
					desc.args[5] = r32->sglistinfo_ptr;
					desc.args[6] = r32->sglistinfo_len;
				}
			} else {
				desc.args[0] = r64->app_id;
				desc.args[1] = r64->req_ptr;
				desc.args[2] = r64->req_len;
				desc.args[3] = r64->resp_ptr;
				desc.args[4] = r64->resp_len;
				if (wl) {
					desc.args[5] = r64->sglistinfo_ptr;
					desc.args[6] = r64->sglistinfo_len;
				}
			}
			ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
			break;
		}
		case QSEOS_CONTINUE_BLOCKED_REQ_COMMAND: {
			const struct qseecom_continue_blocked_request_ireq *r = req_buf;

			smc_id = qseecom.smcinvoke ?
				TZ_OS_CONTINUE_BLOCKED_REQUEST_SMCINVOKE_ID :
				TZ_OS_CONTINUE_BLOCKED_REQUEST_ID;
			desc.arginfo = TZ_OS_CONTINUE_BLOCKED_REQUEST_ID_PARAM_ID;
			desc.args[0] = r->app_or_session_id;
			ret = qseecom_scm_call2_locked(smc_id, &desc, yield_lock);
			break;
		}
		default:
			return -EOPNOTSUPP;
		}
		break;
	default:
		return -EINVAL;
	}

	scm_resp->result = desc.ret[0];
	scm_resp->resp_type = desc.ret[1];
	scm_resp->data = desc.ret[2];
	return ret;
}

static struct qseecom_registered_listener *qseecom_find_listener_nolock(u32 id)
{
	struct qseecom_registered_listener *svc;

	list_for_each_entry(svc, &qseecom.listeners, list)
		if (svc->id == id)
			return svc;
	return NULL;
}

static struct qseecom_registered_app *qseecom_find_app_nolock(const char *name)
{
	struct qseecom_registered_app *app;

	list_for_each_entry(app, &qseecom.apps, list)
		if (!strcmp(app->name, name))
			return app;
	return NULL;
}

static int qseecom_validate_contiguous(struct sg_table *sgt, phys_addr_t *base,
				       size_t *len)
{
	struct scatterlist *sg;
	phys_addr_t expect;
	size_t total = 0;
	int i;

	if (!sgt || !sgt->sgl || !sgt->orig_nents)
		return -EINVAL;
	sg = sgt->sgl;
	expect = sg_phys(sg);
	*base = expect;
	for_each_sg(sgt->sgl, sg, sgt->orig_nents, i) {
		if (sg_phys(sg) != expect)
			return -EOPNOTSUPP;
		expect += sg->length;
		total += sg->length;
	}
	*len = total;
	return 0;
}

/*
 * Map a dma-buf for a QSEE transaction.
 *
 * Every buffer needs its contiguous physical address, because the secure
 * world only ever consumes physical addresses.  Only the buffers that the
 * AP itself reads or writes (the shared buffer, the TA image and the
 * listener buffer) also need a kernel virtual address.
 *
 * A secure carveout exported for a remote VM, such as the SPSS/CDSP heap
 * the Goodix TA allocates with heap 14, carries permissions for that VM
 * only.  qcom_sg_vmap() therefore rejects dma_buf_vmap() with -EPERM for
 * the HLOS VM.  The vendor 4.19 driver never vmap()ed a modified-command
 * buffer either: it resolved the physical address with ion_phys() and left
 * the buffer to the TA.  Keep that behaviour for phys_only buffers.
 */
static int qseecom_dmabuf_map_ex(int fd, struct qseecom_buf *out,
				 bool need_vaddr, bool require_contig)
{
	unsigned long flags = 0;
	int ret;

	memset(out, 0, sizeof(*out));
	if (fd < 0)
		return -EINVAL;
	out->dmabuf = dma_buf_get(fd);
	if (IS_ERR(out->dmabuf)) {
		ret = PTR_ERR(out->dmabuf);
		out->dmabuf = NULL;
		return ret;
	}
	out->attach = dma_buf_attach(out->dmabuf, qseecom.dev);
	if (IS_ERR(out->attach)) {
		ret = PTR_ERR(out->attach);
		out->attach = NULL;
		goto err_put;
	}
	out->sgt = dma_buf_map_attachment(out->attach, DMA_BIDIRECTIONAL);
	if (IS_ERR(out->sgt)) {
		ret = PTR_ERR(out->sgt);
		out->sgt = NULL;
		goto err_detach;
	}
	if (require_contig) {
		ret = qseecom_validate_contiguous(out->sgt, &out->phys, &out->len);
		if (ret)
			goto err_unmap;
	} else {
		if (!out->sgt || !out->sgt->sgl || !out->sgt->nents ||
		    !out->sgt->sgl->length) {
			ret = -EINVAL;
			goto err_unmap;
		}
		out->phys = sg_phys(out->sgt->sgl);
		out->len = out->sgt->sgl->length;
	}
	if (!need_vaddr) {
		if (require_contig && qtee_shmbridge_is_enabled() &&
		    out->dmabuf->exp_name &&
		    !strcmp(out->dmabuf->exp_name, "qcom,secure-cdsp")) {
			u32 vmid = VMID_CP_CDSP;
			u32 perm = PERM_READ | PERM_WRITE;

			ret = qtee_shmbridge_register(out->phys, out->len,
						      &vmid, &perm, 1,
						      PERM_READ | PERM_WRITE,
						      &out->shmbridge_handle);
			if (ret) {
				pr_err("shmbridge register failed for %s pa=%pa len=%zu: %d\n",
				       out->dmabuf->exp_name, &out->phys,
				       out->len, ret);
				goto err_unmap;
			}
			out->has_shmbridge = true;
		}
		out->phys_only = true;
		return 0;
	}
	ret = dma_buf_get_flags(out->dmabuf, &flags);
	if (!ret && (flags & ION_FLAG_SECURE_R47)) {
		ret = -EOPNOTSUPP;
		goto err_unmap;
	}
	ret = dma_buf_begin_cpu_access(out->dmabuf, DMA_BIDIRECTIONAL);
	if (ret)
		goto err_unmap;
	out->cpu_owned = true;
	ret = dma_buf_vmap(out->dmabuf, &out->map);
	if (ret)
		goto err_end_cpu;
	out->vaddr = out->map.vaddr;
	return 0;

err_end_cpu:
	if (out->cpu_owned) {
		dma_buf_end_cpu_access(out->dmabuf, DMA_BIDIRECTIONAL);
		out->cpu_owned = false;
	}
err_unmap:
	dma_buf_unmap_attachment(out->attach, out->sgt, DMA_BIDIRECTIONAL);
err_detach:
	dma_buf_detach(out->dmabuf, out->attach);
err_put:
	dma_buf_put(out->dmabuf);
	memset(out, 0, sizeof(*out));
	return ret;
}

static int qseecom_dmabuf_map(int fd, struct qseecom_buf *out, bool need_vaddr)
{
	return qseecom_dmabuf_map_ex(fd, out, need_vaddr, true);
}

static void qseecom_dmabuf_unmap(struct qseecom_buf *buf)
{
	if (!buf->dmabuf)
		return;
	if (buf->has_shmbridge) {
		qtee_shmbridge_deregister(buf->shmbridge_handle);
		buf->has_shmbridge = false;
		buf->shmbridge_handle = 0;
	}
	if (buf->vaddr)
		dma_buf_vunmap(buf->dmabuf, &buf->map);
	if (buf->cpu_owned) {
		dma_buf_end_cpu_access(buf->dmabuf, DMA_BIDIRECTIONAL);
		buf->cpu_owned = false;
	}
	dma_buf_unmap_attachment(buf->attach, buf->sgt, DMA_BIDIRECTIONAL);
	dma_buf_detach(buf->dmabuf, buf->attach);
	dma_buf_put(buf->dmabuf);
	memset(buf, 0, sizeof(*buf));
}

static bool qseecom_range_in_sb(unsigned long base, size_t len,
				unsigned long ptr, unsigned int size)
{
	if (!size)
		return true;
	if (ptr < base || ptr - base >= len)
		return false;
	return size <= len - (ptr - base);
}

static int qseecom_cache_clean(struct qseecom_buf *buf)
{
	int ret = 0;

	if (!buf->dmabuf || buf->phys_only || !buf->cpu_owned)
		return 0;
	ret = dma_buf_end_cpu_access(buf->dmabuf, DMA_BIDIRECTIONAL);
	if (!ret)
		buf->cpu_owned = false;
	return ret;
}

static int qseecom_cache_invalidate(struct qseecom_buf *buf)
{
	int ret;

	if (!buf->dmabuf || buf->phys_only || buf->cpu_owned)
		return 0;
	ret = dma_buf_begin_cpu_access(buf->dmabuf, DMA_BIDIRECTIONAL);
	if (!ret)
		buf->cpu_owned = true;
	return ret;
}

static phys_addr_t qseecom_uvirt_to_phys(struct qseecom_dev_handle *data,
					 unsigned long virt)
{
	return data->sb.phys + (virt - data->user_sb_base);
}

static u8 *qseecom_uvirt_to_kvirt(struct qseecom_dev_handle *data,
				  unsigned long virt)
{
	return data->sb.vaddr + (virt - data->user_sb_base);
}

static int qseecom_register_listener(struct qseecom_dev_handle *data,
				     void __user *argp)
{
	struct qseecom_register_listener_req req;
	struct qseecom_register_listener_64bit_ireq ireq64 = {0};
	struct qseecom_register_listener_ireq ireq32 = {0};
	struct qseecom_registered_listener *svc;
	struct qseecom_command_scm_resp resp = {0};
	void *cmd;
	size_t cmd_len;
	int ret;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (!req.listener_id || !req.virt_sb_base || !req.sb_size || req.ifd_data_fd < 0)
		return -EINVAL;
	if (!access_ok((void __user *)req.virt_sb_base, req.sb_size))
		return -EFAULT;

	mutex_lock(&qseecom.app_lock);
	ret = qseecom_wait_no_app_blocked_locked(true);
	if (ret) {
		mutex_unlock(&qseecom.app_lock);
		return ret;
	}
	mutex_lock(&qseecom.listener_lock);
	if (data->type != QSEE_CLIENT_NONE || qseecom_find_listener_nolock(req.listener_id)) {
		mutex_unlock(&qseecom.listener_lock);
		mutex_unlock(&qseecom.app_lock);
		return -EBUSY;
	}

	svc = kzalloc(sizeof(*svc), GFP_KERNEL);
	if (!svc) {
		mutex_unlock(&qseecom.listener_lock);
		mutex_unlock(&qseecom.app_lock);
		return -ENOMEM;
	}
	refcount_set(&svc->refs, 1);
	svc->id = req.listener_id;
	svc->user_base = (unsigned long)req.virt_sb_base;
	svc->user_len = req.sb_size;
	init_waitqueue_head(&svc->rcv_wq);
	init_waitqueue_head(&svc->block_wq);
	svc->sginfo = qseecom_tzbuf_alloc(SGLISTINFO_TABLE_SIZE,
					  &svc->sg_shm.paddr, &svc->sg_shm);
	if (!svc->sginfo) {
		kfree(svc);
		mutex_unlock(&qseecom.listener_lock);
		mutex_unlock(&qseecom.app_lock);
		return -ENOMEM;
	}
	ret = qseecom_dmabuf_map(req.ifd_data_fd, &svc->buf, true);
	if (ret)
		goto err_free;
	if (svc->buf.len < req.sb_size || svc->buf.len > U32_MAX) {
		ret = -EINVAL;
		goto err_unmap;
	}

	if (qseecom.qsee_version < QSEE_VERSION_40) {
		if (svc->buf.len >= PHY_ADDR_4G ||
		    svc->buf.phys > PHY_ADDR_4G - svc->buf.len) {
			ret = -EINVAL;
			goto err_unmap;
		}
		ireq32.qsee_cmd_id = QSEOS_REGISTER_LISTENER;
		ireq32.listener_id = req.listener_id;
		ireq32.sb_ptr = svc->buf.phys;
		ireq32.sb_len = svc->buf.len;
		cmd = &ireq32;
		cmd_len = sizeof(ireq32);
	} else {
		ireq64.qsee_cmd_id = QSEOS_REGISTER_LISTENER;
		ireq64.listener_id = req.listener_id;
		ireq64.sb_ptr = svc->buf.phys;
		ireq64.sb_len = svc->buf.len;
		cmd = &ireq64;
		cmd_len = sizeof(ireq64);
	}

	ret = qseecom_cache_clean(&svc->buf);
	if (ret)
		goto err_unmap;
	ret = qseecom_scm_call(SCM_SVC_TZSCHEDULER, 1, cmd, cmd_len, &resp);
	if (ret || resp.result != QSEOS_RESULT_SUCCESS) {
		ret = ret ?: -EPERM;
		goto err_unmap;
	}

	list_add_tail(&svc->list, &qseecom.listeners);
	data->listener_id = req.listener_id;
	data->type = QSEE_CLIENT_LISTENER;
	mutex_unlock(&qseecom.listener_lock);
	mutex_unlock(&qseecom.app_lock);
	return 0;

err_unmap:
	qseecom_dmabuf_unmap(&svc->buf);
err_free:
	qtee_shmbridge_free_shm(&svc->sg_shm);
	kfree(svc);
	mutex_unlock(&qseecom.listener_lock);
	mutex_unlock(&qseecom.app_lock);
	return ret;
}

static void qseecom_listener_put(struct qseecom_registered_listener *svc)
{
	if (!refcount_dec_and_test(&svc->refs))
		return;

	qseecom_dmabuf_unmap(&svc->buf);
	qtee_shmbridge_free_shm(&svc->sg_shm);
	kfree(svc);
}

static int qseecom_unregister_listener(struct qseecom_dev_handle *data)
{
	struct qseecom_unregister_listener_ireq ireq = {
		.qsee_cmd_id = QSEOS_DEREGISTER_LISTENER,
	};
	struct qseecom_command_scm_resp resp = {0};
	struct qseecom_registered_listener *svc;
	int ret;

	mutex_lock(&qseecom.listener_lock);
	svc = qseecom_find_listener_nolock(data->listener_id);
	if (!svc || svc->abort) {
		mutex_unlock(&qseecom.listener_lock);
		return -ENODATA;
	}
	ireq.listener_id = svc->id;
	WRITE_ONCE(svc->abort, 1);
	wake_up_all(&svc->rcv_wq);
	wake_up_all(&svc->block_wq);
	wake_up_all(&qseecom.send_resp_wq);
	mutex_unlock(&qseecom.listener_lock);

	wait_event(svc->block_wq, !READ_ONCE(svc->in_use));
	mutex_lock(&qseecom.app_lock);
	ret = qseecom_wait_no_app_blocked_locked(!data->abort);
	if (ret) {
		mutex_unlock(&qseecom.app_lock);
		return ret;
	}
	mutex_lock(&qseecom.listener_lock);
	ret = qseecom_scm_call(SCM_SVC_TZSCHEDULER, 1, &ireq, sizeof(ireq), &resp);
	if (ret || resp.result != QSEOS_RESULT_SUCCESS) {
		if (!data->abort)
			WRITE_ONCE(svc->abort, 0);
		goto out;
	}
	list_del(&svc->list);
	data->listener_id = 0;
	data->type = QSEE_CLIENT_NONE;
	qseecom_listener_put(svc);
out:
	mutex_unlock(&qseecom.listener_lock);
	mutex_unlock(&qseecom.app_lock);
	return ret ?: (resp.result == QSEOS_RESULT_SUCCESS ? 0 : -EPERM);
}

static int qseecom_receive_req(struct qseecom_dev_handle *data)
{
	struct qseecom_registered_listener *svc;
	int ret;

	mutex_lock(&qseecom.listener_lock);
	svc = qseecom_find_listener_nolock(data->listener_id);
	if (svc)
		refcount_inc(&svc->refs);
	mutex_unlock(&qseecom.listener_lock);
	if (!svc)
		return -ENODATA;

	ret = wait_event_interruptible(svc->rcv_wq,
				       READ_ONCE(svc->rcv_req) || READ_ONCE(svc->abort));
	mutex_lock(&qseecom.listener_lock);
	if (svc->abort)
		ret = -ENODEV;
	else if (!ret)
		WRITE_ONCE(svc->rcv_req, 0);
	mutex_unlock(&qseecom.listener_lock);
	qseecom_listener_put(svc);
	return ret;
}

static int qseecom_send_resp(struct qseecom_dev_handle *data)
{
	struct qseecom_registered_listener *svc;

	mutex_lock(&qseecom.listener_lock);
	svc = qseecom_find_listener_nolock(data->listener_id);
	if (!svc || svc->abort || !svc->in_use || svc->send_resp) {
		mutex_unlock(&qseecom.listener_lock);
		return -ENODATA;
	}
	WRITE_ONCE(svc->send_resp, 1);
	wake_up_all(&qseecom.send_resp_wq);
	mutex_unlock(&qseecom.listener_lock);
	return 0;
}

static int qseecom_send_listener_response(struct qseecom_dev_handle *data,
		struct qseecom_registered_listener *svc, u32 status,
		struct qseecom_command_scm_resp *resp)
{
	struct qseecom_client_listener_data_64bit_irsp rsp64 = {0};
	struct qseecom_client_listener_data_irsp rsp32 = {0};
	void *cmd;
	size_t len;
	bool whitelist = qseecom.whitelist && svc->sginfo;

	if (qseecom_cache_clean(&svc->buf))
		status = QSEOS_RESULT_FAILURE;

	if (qseecom.qsee_version < QSEE_VERSION_40) {
		rsp32.listener_id = svc->id;
		rsp32.status = status;
		if (whitelist) {
			rsp32.sglistinfo_ptr = svc->sg_shm.paddr;
			rsp32.sglistinfo_len = SGLISTINFO_TABLE_SIZE;
		}
		cmd = &rsp32;
		len = sizeof(rsp32);
	} else {
		rsp64.listener_id = svc->id;
		rsp64.status = status;
		if (whitelist) {
			rsp64.sglistinfo_ptr = svc->sg_shm.paddr;
			rsp64.sglistinfo_len = SGLISTINFO_TABLE_SIZE;
		}
		cmd = &rsp64;
		len = sizeof(rsp64);
	}
	*(u32 *)cmd = whitelist ? QSEOS_LISTENER_DATA_RSP_COMMAND_WHITELIST :
		QSEOS_LISTENER_DATA_RSP_COMMAND;
	if (svc->sginfo)
		qtee_shmbridge_flush_shm_buf(&svc->sg_shm);
	return qseecom_scm_call(SCM_SVC_TZSCHEDULER, 1, cmd, len, resp);
}

/* Handle INCOMPLETE and phase-2 BLOCKED_ON_LISTENER replies. */
static void qseecom_finish_modfds(struct qseecom_buf *bufs, u8 **slots,
				  u32 width);

static int qseecom_process_incomplete(struct qseecom_dev_handle *data,
				      struct qseecom_command_scm_resp *resp,
				      struct qseecom_registered_app *app)
{
	struct qseecom_registered_listener *svc;
	struct qseecom_continue_blocked_request_ireq cont = {0};
	bool counted = false;
	int ret = 0;

	if (resp->result == QSEOS_RESULT_INCOMPLETE ||
	    resp->result == QSEOS_RESULT_BLOCKED_ON_LISTENER) {
		qseecom.app_block_ref_cnt++;
		if (app)
			WRITE_ONCE(app->app_blocked, true);
		counted = true;
	}

	while (!ret && (resp->result == QSEOS_RESULT_INCOMPLETE ||
		      resp->result == QSEOS_RESULT_BLOCKED_ON_LISTENER)) {
		if (resp->result == QSEOS_RESULT_BLOCKED_ON_LISTENER) {
			u32 lid = resp->data;
			u32 session = resp->resp_type;

			mutex_lock(&qseecom.listener_lock);
			svc = qseecom_find_listener_nolock(lid);
			if (svc)
				refcount_inc(&svc->refs);
			mutex_unlock(&qseecom.listener_lock);
			if (!svc) {
				ret = -ENODATA;
				goto out;
			}
			mutex_unlock(&qseecom.app_lock);
			ret = wait_event_killable(svc->block_wq,
				!READ_ONCE(svc->in_use) ||
				READ_ONCE(svc->abort) ||
				READ_ONCE(data->abort));
			mutex_lock(&qseecom.app_lock);
			if (READ_ONCE(svc->abort) || READ_ONCE(data->abort))
				ret = -ENODEV;
			qseecom_listener_put(svc);
			if (ret)
				goto out;
			cont.qsee_cmd_id = QSEOS_CONTINUE_BLOCKED_REQ_COMMAND;
			cont.app_or_session_id = qseecom.smcinvoke ? session : data->app_id;
			ret = qseecom_scm_call(SCM_SVC_TZSCHEDULER, 1,
					       &cont, sizeof(cont), resp);
			continue;
		}

		mutex_lock(&qseecom.listener_lock);
		svc = qseecom_find_listener_nolock(resp->data);
		if (svc && !svc->abort && !svc->in_use) {
			WRITE_ONCE(svc->in_use, true);
			qseecom_cache_invalidate(&svc->buf);
			WRITE_ONCE(svc->rcv_req, 1);
			wake_up_interruptible(&svc->rcv_wq);
		} else {
			svc = NULL;
		}
		mutex_unlock(&qseecom.listener_lock);
		if (!svc) {
			ret = -ENODATA;
			goto out;
		}

		mutex_unlock(&qseecom.app_lock);
		ret = wait_event_killable(qseecom.send_resp_wq,
					  READ_ONCE(svc->send_resp) ||
					  READ_ONCE(svc->abort) ||
					  READ_ONCE(data->abort));
		mutex_lock(&qseecom.app_lock);
		if (ret)
			ret = -ERESTARTSYS;
		if (READ_ONCE(svc->abort) || READ_ONCE(data->abort))
			ret = -ENODEV;

		mutex_lock(&qseecom.listener_lock);
		WRITE_ONCE(svc->send_resp, 1);
		mutex_unlock(&qseecom.listener_lock);
		{
			int scm_ret = qseecom_send_listener_response(data, svc,
				ret ? QSEOS_RESULT_FAILURE : QSEOS_RESULT_SUCCESS, resp);

			if (!ret)
				ret = scm_ret;
		}
		mutex_lock(&qseecom.listener_lock);
		qseecom_cache_invalidate(&svc->buf);
		qseecom_finish_modfds(svc->modfds, svc->modfd_slots, svc->modfd_width);
		WRITE_ONCE(svc->send_resp, 0);
		WRITE_ONCE(svc->rcv_req, 0);
		WRITE_ONCE(svc->in_use, false);
		memset(svc->sginfo, 0, SGLISTINFO_TABLE_SIZE);
		svc->sgcount = 0;
		wake_up_all(&svc->block_wq);
		mutex_unlock(&qseecom.listener_lock);
	}

	if (!ret && resp->result != QSEOS_RESULT_SUCCESS &&
	    resp->result != QSEOS_RESULT_CBACK_REQUEST)
		ret = -EINVAL;
out:
	if (counted) {
		if (app)
			WRITE_ONCE(app->app_blocked, false);
		qseecom.app_block_ref_cnt--;
		wake_up_all(&qseecom.app_block_wq);
	}
	return ret;
}

static int qseecom_set_client_mem_param(struct qseecom_dev_handle *data,
					void __user *argp)
{
	struct qseecom_set_sb_mem_param_req req;
	int ret;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (req.ifd_data_fd < 0 || !req.virt_sb_base || !req.sb_len)
		return -EINVAL;
	if (!access_ok((void __user *)req.virt_sb_base, req.sb_len))
		return -EFAULT;
	if (data->sb.dmabuf)
		return -EBUSY;
	ret = qseecom_dmabuf_map(req.ifd_data_fd, &data->sb, true);
	if (ret)
		return ret;
	if (data->sb.len < req.sb_len) {
		qseecom_dmabuf_unmap(&data->sb);
		return -EINVAL;
	}
	data->user_sb_base = (unsigned long)req.virt_sb_base;
	data->sb.len = req.sb_len;
	return 0;
}

static int qseecom_validate_send_cmd(struct qseecom_dev_handle *data,
				     const struct qseecom_send_cmd_req *req)
{
	if (!data->app_id || !data->sb.dmabuf || !req->cmd_req_buf ||
	    !req->cmd_req_len)
		return -EINVAL;
	if (!qseecom_range_in_sb(data->user_sb_base, data->sb.len,
				 (unsigned long)req->cmd_req_buf, req->cmd_req_len))
		return -EINVAL;
	if (req->resp_len && !qseecom_range_in_sb(data->user_sb_base, data->sb.len,
				 (unsigned long)req->resp_buf, req->resp_len))
		return -EINVAL;
	if (req->cmd_req_len > UINT_MAX - req->resp_len ||
	    req->cmd_req_len + req->resp_len > data->sb.len)
		return -EINVAL;
	return 0;
}

static int qseecom_send_cmd_common(struct qseecom_dev_handle *data,
				   struct qseecom_send_cmd_req *req, bool phys)
{
	struct qseecom_client_send_data_64bit_ireq req64 = {0};
	struct qseecom_client_send_data_ireq req32 = {0};
	struct qseecom_command_scm_resp resp = {0};
	struct qseecom_registered_app *app;
	bool whitelist = qseecom.whitelist && data->sginfo;
	void *cmd;
	size_t len;
	int ret;

	if (qseecom.qsee_version < QSEE_VERSION_40) {
		req32.app_id = data->app_id;
		req32.req_ptr = phys ? (u32)(uintptr_t)req->cmd_req_buf :
			(u32)qseecom_uvirt_to_phys(data, (unsigned long)req->cmd_req_buf);
		req32.rsp_ptr = phys ? (u32)(uintptr_t)req->resp_buf :
			(u32)qseecom_uvirt_to_phys(data, (unsigned long)req->resp_buf);
		req32.req_len = req->cmd_req_len;
		req32.rsp_len = req->resp_len;
		if (whitelist) {
			req32.sglistinfo_ptr = data->sg_shm.paddr;
			req32.sglistinfo_len = SGLISTINFO_TABLE_SIZE;
		}
		cmd = &req32;
		len = sizeof(req32);
	} else {
		req64.app_id = data->app_id;
		req64.req_ptr = phys ? (u64)(uintptr_t)req->cmd_req_buf :
			qseecom_uvirt_to_phys(data, (unsigned long)req->cmd_req_buf);
		req64.rsp_ptr = phys ? (u64)(uintptr_t)req->resp_buf :
			qseecom_uvirt_to_phys(data, (unsigned long)req->resp_buf);
		req64.req_len = req->cmd_req_len;
		req64.rsp_len = req->resp_len;
		if (data->app_arch == ELFCLASS32 &&
		    (req64.req_ptr >= PHY_ADDR_4G - req64.req_len ||
		     req64.rsp_ptr >= PHY_ADDR_4G - req64.rsp_len))
			return -EINVAL;
		if (whitelist) {
			req64.sglistinfo_ptr = data->sg_shm.paddr;
			req64.sglistinfo_len = SGLISTINFO_TABLE_SIZE;
		}
		cmd = &req64;
		len = sizeof(req64);
	}
	*(u32 *)cmd = whitelist ? QSEOS_CLIENT_SEND_DATA_COMMAND_WHITELIST :
		QSEOS_CLIENT_SEND_DATA_COMMAND;
	if (data->sginfo)
		qtee_shmbridge_flush_shm_buf(&data->sg_shm);

	ret = qseecom_cache_clean(&data->sb);
	if (ret)
		return ret;
	app = qseecom_lookup_registered_app(data);
	mutex_lock(&qseecom.app_lock);
	ret = qseecom_wait_app_unblocked_locked(app);
	if (!ret) {
		ret = qseecom_scm_call(SCM_SVC_TZSCHEDULER, 1, cmd, len, &resp);
		if (!ret)
			ret = qseecom_process_incomplete(data, &resp, app);
	}
	mutex_unlock(&qseecom.app_lock);
	qseecom_cache_invalidate(&data->sb);
	memset(data->sginfo, 0, SGLISTINFO_TABLE_SIZE);
	data->sgcount = 0;
	return ret;
}

static int qseecom_send_cmd(struct qseecom_dev_handle *data, void __user *argp)
{
	struct qseecom_send_cmd_req req;
	int ret;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	ret = qseecom_validate_send_cmd(data, &req);
	if (ret)
		return ret;
	return qseecom_send_cmd_common(data, &req, false);
}

static void qseecom_finish_modfds(struct qseecom_buf *bufs, u8 **slots, u32 width)
{
	int i;

	for (i = 0; i < MAX_ION_FD; i++) {
		if (slots[i]) {
			memset(slots[i], 0, width);
			slots[i] = NULL;
		}
		if (bufs[i].dmabuf) {
			qseecom_cache_invalidate(&bufs[i]);
			qseecom_dmabuf_unmap(&bufs[i]);
		}
	}
}

/* Keep every buffer pinned until secure world consumes its physical address. */
static int qseecom_patch_modfd(struct qseecom_ion_fd_info *fds, u8 *kbuf,
			      u32 buf_len, u32 user_off_base, bool is64,
			      struct sglist_info *sginfo, u32 *sgcount,
			      struct qseecom_buf *bufs, u8 **slots)
{
	u32 width = is64 ? sizeof(u64) : sizeof(u32);
	int i, ret;

	for (i = 0; i < MAX_ION_FD; i++) {
		u32 off = fds[i].cmd_buf_offset;
		struct qseecom_buf *buf = &bufs[i];

		if (fds[i].fd <= 0)
			continue;
		if (off >= buf_len || width > buf_len - off ||
		    (u64)off + user_off_base >= BIT_ULL(30))
			return -EINVAL;
		ret = qseecom_dmabuf_map(fds[i].fd, buf, false);
		if (ret)
			return ret;
		if (buf->len > U32_MAX || (!is64 &&
		    buf->phys > PHY_ADDR_4G - buf->len))
			return -EINVAL;
		ret = qseecom_cache_clean(buf);
		if (ret)
			return ret;

		slots[i] = kbuf + off;
		if (is64)
			put_unaligned_le64(buf->phys, slots[i]);
		else
			put_unaligned_le32(buf->phys, slots[i]);
		sginfo[i].indexAndFlags =
			SGLISTINFO_SET_INDEX_FLAG(1, is64, off + user_off_base);
		sginfo[i].sizeOrCount = buf->len;
		*sgcount = i + 1;
	}
	return 0;
}

static int qseecom_send_modfd_cmd(struct qseecom_dev_handle *data,
				  void __user *argp, bool is64)
{
	struct qseecom_send_modfd_cmd_req req;
	struct qseecom_buf bufs[MAX_ION_FD] = {};
	u8 *slots[MAX_ION_FD] = {};
	struct qseecom_send_cmd_req plain;
	struct qtee_shm shm = {0};
	phys_addr_t pa;
	u8 *kbuf, *ureq, *ursp;
	size_t total;
	bool aliased;
	int ret;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	plain.cmd_req_buf = req.cmd_req_buf;
	plain.cmd_req_len = req.cmd_req_len;
	plain.resp_buf = req.resp_buf;
	plain.resp_len = req.resp_len;
	ret = qseecom_validate_send_cmd(data, &plain);
	if (ret)
		return ret;
	if (req.cmd_req_len > UINT_MAX - req.resp_len)
		return -EINVAL;
	aliased = req.resp_len && req.cmd_req_buf == req.resp_buf;
	total = PAGE_ALIGN(aliased ?
			   max_t(size_t, req.cmd_req_len, req.resp_len) :
			   (size_t)req.cmd_req_len + req.resp_len);
	kbuf = qseecom_tzbuf_alloc(total, &pa, &shm);
	if (!kbuf)
		return -ENOMEM;
	ureq = qseecom_uvirt_to_kvirt(data, (unsigned long)req.cmd_req_buf);
	ursp = req.resp_len ?
		qseecom_uvirt_to_kvirt(data, (unsigned long)req.resp_buf) : NULL;
	memcpy(kbuf, ureq, aliased ?
	       max_t(size_t, req.cmd_req_len, req.resp_len) : req.cmd_req_len);
	if (req.resp_len && !aliased)
		memcpy(kbuf + req.cmd_req_len, ursp, req.resp_len);

	ret = qseecom_patch_modfd(req.ifd_data, kbuf, req.cmd_req_len,
				  0, is64, data->sginfo, &data->sgcount, bufs, slots);
	if (!ret) {
		plain.cmd_req_buf = (void *)(uintptr_t)pa;
		plain.resp_buf = aliased ? (void *)(uintptr_t)pa :
				 (void *)(uintptr_t)(pa + req.cmd_req_len);
		qtee_shmbridge_flush_shm_buf(&shm);
		ret = qseecom_send_cmd_common(data, &plain, true);
		qtee_shmbridge_inv_shm_buf(&shm);
	}
	qseecom_finish_modfds(bufs, slots, is64 ? sizeof(u64) : sizeof(u32));
	memset(data->sginfo, 0, SGLISTINFO_TABLE_SIZE);
	data->sgcount = 0;
	if (!ret) {
		if (aliased) {
			memcpy(ureq, kbuf,
			       max_t(size_t, req.cmd_req_len, req.resp_len));
		} else {
			if (req.resp_len)
				memcpy(ursp, kbuf + req.cmd_req_len, req.resp_len);
			memcpy(ureq, kbuf, req.cmd_req_len);
		}
	}
	qtee_shmbridge_free_shm(&shm);
	return ret;
}

static int qseecom_send_modfd_resp(struct qseecom_dev_handle *data,
				   void __user *argp, bool is64)
{
	struct qseecom_send_modfd_listener_resp req;
	struct qseecom_registered_listener *svc;
	u8 *kresp;
	u32 offbase;
	int ret;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	mutex_lock(&qseecom.listener_lock);
	svc = qseecom_find_listener_nolock(data->listener_id);
	if (!svc || svc->abort || !svc->in_use || svc->send_resp) {
		ret = -ENODATA;
		goto out;
	}
	if (!req.resp_buf_ptr || !qseecom_range_in_sb(svc->user_base, svc->user_len,
				(unsigned long)req.resp_buf_ptr, req.resp_len)) {
		ret = -EINVAL;
		goto out;
	}
	offbase = (unsigned long)req.resp_buf_ptr - svc->user_base;
	kresp = svc->buf.vaddr + offbase;
	svc->modfd_width = is64 ? sizeof(u64) : sizeof(u32);
	ret = qseecom_patch_modfd(req.ifd_data, kresp, req.resp_len, offbase,
				  is64, svc->sginfo, &svc->sgcount,
				  svc->modfds, svc->modfd_slots);
	if (ret) {
		qseecom_finish_modfds(svc->modfds, svc->modfd_slots, svc->modfd_width);
		memset(svc->sginfo, 0, SGLISTINFO_TABLE_SIZE);
		svc->sgcount = 0;
		goto out;
	}
	WRITE_ONCE(svc->send_resp, 1);
	wake_up_all(&qseecom.send_resp_wq);
out:
	mutex_unlock(&qseecom.listener_lock);
	return ret;
}

struct qseecom_param_memref {
	u32 buffer;
	u32 size;
};

struct qseecom_qteec_modfd_slot {
	struct qseecom_buf buf;
	struct qtee_shm sg_shm;
	u8 *slot;
	u32 clear_len;
};

static int qseecom_qteec_validate_msg(struct qseecom_dev_handle *data,
				      const struct qseecom_qteec_req *req)
{
	if (qseecom.qsee_version < QSEE_VERSION_40)
		return -EINVAL;
	if (data->type != QSEE_CLIENT_APP || !data->app_id || !data->sb.dmabuf)
		return -EINVAL;
	if (!req->req_ptr || !req->resp_ptr || !req->req_len || !req->resp_len)
		return -EINVAL;
	if (req->req_len > UINT_MAX - req->resp_len)
		return -EINVAL;
	if (req->req_len + req->resp_len > data->sb.len)
		return -ENOMEM;
	if (!qseecom_range_in_sb(data->user_sb_base, data->sb.len,
				 (unsigned long)req->req_ptr, req->req_len))
		return -EINVAL;
	if (!qseecom_range_in_sb(data->user_sb_base, data->sb.len,
				 (unsigned long)req->resp_ptr, req->resp_len))
		return -EINVAL;
	return 0;
}

static void qseecom_qteec_finish_modfds(struct qseecom_qteec_modfd_slot *slots)
{
	int i;

	for (i = 0; i < MAX_ION_FD; i++) {
		if (slots[i].slot) {
			memset(slots[i].slot, 0, slots[i].clear_len);
			slots[i].slot = NULL;
			slots[i].clear_len = 0;
		}
		if (slots[i].sg_shm.vaddr)
			qtee_shmbridge_free_shm(&slots[i].sg_shm);
		if (slots[i].buf.dmabuf) {
			qseecom_cache_invalidate(&slots[i].buf);
			qseecom_dmabuf_unmap(&slots[i].buf);
		}
	}
}

static int qseecom_qteec_patch_modfd(const struct qseecom_ion_fd_info *fds,
				     u8 *kbuf, u32 buf_len,
				     struct sglist_info *sginfo, u32 *sgcount,
				     struct qseecom_qteec_modfd_slot *slots)
{
	int i, ret;

	for (i = 0; i < MAX_ION_FD; i++) {
		u32 off = fds[i].cmd_buf_offset;
		struct qseecom_qteec_modfd_slot *st = &slots[i];
		u8 *update;
		u32 cur_val;

		if (fds[i].fd <= 0)
			continue;
		if (buf_len < sizeof(struct qseecom_param_memref) ||
		    off > buf_len - sizeof(struct qseecom_param_memref) ||
		    off >= BIT(30))
			return -EINVAL;

		update = kbuf + off;
		cur_val = get_unaligned_le32(update);

		if (cur_val == 0) {
			struct sg_table *sgt;
			struct scatterlist *sg;
			struct qseecom_sg_entry *sg_entry;
			phys_addr_t sg_pa;
			size_t sg_size;
			void *sg_vaddr;
			u32 j;

			ret = qseecom_dmabuf_map_ex(fds[i].fd, &st->buf, false, false);
			if (ret)
				return ret;
			sgt = st->buf.sgt;
			if (!sgt || !sgt->sgl || !sgt->nents || !sgt->sgl->length)
				return -EINVAL;
			if (sgt->nents > (PAGE_ALIGN(U32_MAX >> 1) - sizeof(u32)) /
					 sizeof(struct qseecom_sg_entry))
				return -ENOMEM;

			sg_size = PAGE_ALIGN(sizeof(u32) +
					     sizeof(struct qseecom_sg_entry) * sgt->nents);
			sg_vaddr = qseecom_tzbuf_alloc(sg_size, &sg_pa, &st->sg_shm);
			if (!sg_vaddr)
				return -ENOMEM;
			if (sg_pa > PHY_ADDR_4G - sg_size)
				return -EINVAL;

			*(u32 *)sg_vaddr = sgt->nents;
			sg_entry = (struct qseecom_sg_entry *)((u8 *)sg_vaddr + sizeof(u32));
			for_each_sg(sgt->sgl, sg, sgt->nents, j) {
				phys_addr_t p = sg_phys(sg);

				if (p > PHY_ADDR_4G - sg->length)
					return -EINVAL;
				sg_entry[j].phys_addr = (u32)p;
				sg_entry[j].len = sg->length;
			}
			qtee_shmbridge_flush_shm_buf(&st->sg_shm);

			put_unaligned_le32((u32)sg_pa, update);
			put_unaligned_le32((u32)sg_size, update + sizeof(u32));
			st->slot = update;
			st->clear_len = sizeof(struct qseecom_param_memref);

			sginfo[i].indexAndFlags =
				SGLISTINFO_SET_INDEX_FLAG((sgt->nents == 1), 0, off);
			sginfo[i].sizeOrCount =
				(sgt->nents == 1) ? sgt->sgl->length : sgt->nents;
			*sgcount = i + 1;
		} else {
			ret = qseecom_dmabuf_map_ex(fds[i].fd, &st->buf, false, true);
			if (ret)
				return ret;
			if (st->buf.len > U32_MAX ||
			    st->buf.phys > PHY_ADDR_4G - st->buf.len)
				return -EINVAL;
			ret = qseecom_cache_clean(&st->buf);
			if (ret)
				return ret;

			put_unaligned_le32((u32)st->buf.phys, update);
			st->slot = update;
			st->clear_len = sizeof(u32);

			sginfo[i].indexAndFlags = SGLISTINFO_SET_INDEX_FLAG(1, 0, off);
			sginfo[i].sizeOrCount = st->buf.len;
			*sgcount = i + 1;
		}
	}
	return 0;
}

static int qseecom_qteec_send_common(struct qseecom_dev_handle *data,
				     const struct qseecom_qteec_req *req,
				     u32 cmd_id, bool phys)
{
	struct qseecom_qteec_64bit_ireq ireq64 = {0};
	struct qseecom_command_scm_resp resp = {0};
	struct qseecom_registered_app *app;
	bool wl = qseecom.whitelist && data->sginfo &&
		  (cmd_id == QSEOS_TEE_OPEN_SESSION ||
		   cmd_id == QSEOS_TEE_INVOKE_COMMAND);
	int ret;

	app = qseecom_lookup_registered_app(data);
	if (!app)
		return -ENOENT;

	ireq64.app_id = data->app_id;
	ireq64.req_ptr = phys ? (u64)(uintptr_t)req->req_ptr :
		qseecom_uvirt_to_phys(data, (unsigned long)req->req_ptr);
	ireq64.req_len = req->req_len;
	ireq64.resp_ptr = phys ? (u64)(uintptr_t)req->resp_ptr :
		qseecom_uvirt_to_phys(data, (unsigned long)req->resp_ptr);
	ireq64.resp_len = req->resp_len;
	if (data->app_arch == ELFCLASS32 &&
	    (ireq64.req_ptr >= PHY_ADDR_4G - ireq64.req_len ||
	     ireq64.resp_ptr >= PHY_ADDR_4G - ireq64.resp_len))
		return -EFAULT;

	if (wl) {
		ireq64.qsee_cmd_id = (cmd_id == QSEOS_TEE_OPEN_SESSION) ?
			QSEOS_TEE_OPEN_SESSION_WHITELIST :
			QSEOS_TEE_INVOKE_COMMAND_WHITELIST;
		ireq64.sglistinfo_ptr = data->sg_shm.paddr;
		ireq64.sglistinfo_len = SGLISTINFO_TABLE_SIZE;
		qtee_shmbridge_flush_shm_buf(&data->sg_shm);
	} else {
		ireq64.qsee_cmd_id = cmd_id;
	}

	if (!phys) {
		ret = qseecom_cache_clean(&data->sb);
		if (ret)
			return ret;
	}

	mutex_lock(&qseecom.app_lock);
	ret = qseecom_wait_app_unblocked_locked(app);
	if (!ret) {
		ret = qseecom_scm_call(SCM_SVC_TZSCHEDULER, 1,
				       &ireq64, sizeof(ireq64), &resp);
		if (!ret)
			ret = qseecom_process_incomplete(data, &resp, app);
	}
	mutex_unlock(&qseecom.app_lock);

	if (!phys)
		qseecom_cache_invalidate(&data->sb);
	memset(data->sginfo, 0, SGLISTINFO_TABLE_SIZE);
	data->sgcount = 0;
	return ret;
}

static int qseecom_qteec_issue_modfd(struct qseecom_dev_handle *data,
				     void __user *argp, u32 cmd_id)
{
	struct qseecom_qteec_modfd_req req;
	struct qseecom_qteec_req plain;
	struct qseecom_qteec_modfd_slot slots[MAX_ION_FD] = {};
	struct qtee_shm shm = {0};
	phys_addr_t pa;
	u8 *kbuf, *ureq, *ursp;
	size_t total;
	bool has_fd = false;
	bool aliased;
	int i, ret;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;

	plain.req_ptr = req.req_ptr;
	plain.req_len = req.req_len;
	plain.resp_ptr = req.resp_ptr;
	plain.resp_len = req.resp_len;
	ret = qseecom_qteec_validate_msg(data, &plain);
	if (ret)
		return ret;

	for (i = 0; i < MAX_ION_FD; i++) {
		if (req.ifd_data[i].fd > 0) {
			has_fd = true;
			break;
		}
	}

	if (!has_fd)
		return qseecom_qteec_send_common(data, &plain, cmd_id, false);

	aliased = req.req_ptr == req.resp_ptr;
	total = PAGE_ALIGN(aliased ?
			   max_t(size_t, req.req_len, req.resp_len) :
			   (size_t)req.req_len + req.resp_len);
	kbuf = qseecom_tzbuf_alloc(total, &pa, &shm);
	if (!kbuf)
		return -ENOMEM;

	ureq = qseecom_uvirt_to_kvirt(data, (unsigned long)req.req_ptr);
	ursp = qseecom_uvirt_to_kvirt(data, (unsigned long)req.resp_ptr);
	memcpy(kbuf, ureq, aliased ?
	       max_t(size_t, req.req_len, req.resp_len) : req.req_len);
	if (!aliased)
		memcpy(kbuf + req.req_len, ursp, req.resp_len);

	ret = qseecom_qteec_patch_modfd(req.ifd_data, kbuf, req.req_len,
					data->sginfo, &data->sgcount, slots);
	if (!ret) {
		plain.req_ptr = (void *)(uintptr_t)pa;
		plain.resp_ptr = aliased ? (void *)(uintptr_t)pa :
				 (void *)(uintptr_t)(pa + req.req_len);
		qtee_shmbridge_flush_shm_buf(&shm);
		ret = qseecom_qteec_send_common(data, &plain, cmd_id, true);
		qtee_shmbridge_inv_shm_buf(&shm);
	}

	qseecom_qteec_finish_modfds(slots);
	memset(data->sginfo, 0, SGLISTINFO_TABLE_SIZE);
	data->sgcount = 0;

	if (!ret) {
		if (aliased) {
			memcpy(ureq, kbuf, max_t(size_t, req.req_len, req.resp_len));
		} else {
			memcpy(ursp, kbuf + req.req_len, req.resp_len);
			memcpy(ureq, kbuf, req.req_len);
		}
	}
	qtee_shmbridge_free_shm(&shm);
	return ret;
}

static int qseecom_qteec_close_session(struct qseecom_dev_handle *data,
				       void __user *argp)
{
	struct qseecom_qteec_req req;
	int ret;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	ret = qseecom_qteec_validate_msg(data, &req);
	if (ret)
		return ret;
	return qseecom_qteec_send_common(data, &req, QSEOS_TEE_CLOSE_SESSION, false);
}

static int qseecom_check_app_exists(const char *name, u32 *app_id)
{
	struct qseecom_check_app_ireq req = {0};
	struct qseecom_command_scm_resp resp = {0};
	unsigned long flags;
	struct qseecom_registered_app *app;
	int ret;

	*app_id = 0;
	spin_lock_irqsave(&qseecom.apps_lock, flags);
	app = qseecom_find_app_nolock(name);
	if (app)
		*app_id = app->app_id;
	spin_unlock_irqrestore(&qseecom.apps_lock, flags);
	if (*app_id)
		return 0;

	req.qsee_cmd_id = QSEOS_APP_LOOKUP_COMMAND;
	strlcpy(req.app_name, name, sizeof(req.app_name));
	mutex_lock(&qseecom.app_lock);
	ret = qseecom_wait_no_app_blocked_locked(true);
	if (!ret)
		ret = qseecom_scm_call(SCM_SVC_TZSCHEDULER, 1, &req, sizeof(req), &resp);
	mutex_unlock(&qseecom.app_lock);
	if (ret)
		return ret;
	if (resp.result == QSEOS_RESULT_FAILURE)
		return 0;
	if (resp.resp_type != QSEOS_APP_ID)
		return -EINVAL;
	*app_id = resp.data;
	return 0;
}

static int qseecom_start_app(struct qseecom_dev_handle *data,
			     const struct qseecom_load_img_req *req, u32 *app_id)
{
	struct qseecom_load_app_64bit_ireq load64 = {0};
	struct qseecom_load_app_ireq load32 = {0};
	struct qseecom_command_scm_resp resp = {0};
	struct qseecom_buf img;
	void *cmd;
	size_t cmd_len;
	int ret;

	ret = qseecom_dmabuf_map(req->ifd_data_fd, &img, true);
	if (ret)
		return ret;
	if (req->mdt_len > img.len || req->img_len > img.len) {
		qseecom_dmabuf_unmap(&img);
		return -EINVAL;
	}
	if (qseecom.qsee_version < QSEE_VERSION_40) {
		if (img.len >= PHY_ADDR_4G || img.phys > PHY_ADDR_4G - img.len) {
			qseecom_dmabuf_unmap(&img);
			return -EINVAL;
		}
		load32.qsee_cmd_id = QSEOS_APP_START_COMMAND;
		load32.mdt_len = req->mdt_len;
		load32.img_len = req->img_len;
		load32.phy_addr = img.phys;
		strlcpy(load32.app_name, req->img_name, sizeof(load32.app_name));
		cmd = &load32;
		cmd_len = sizeof(load32);
	} else {
		load64.qsee_cmd_id = QSEOS_APP_START_COMMAND;
		load64.mdt_len = req->mdt_len;
		load64.img_len = req->img_len;
		load64.phy_addr = img.phys;
		strlcpy(load64.app_name, req->img_name, sizeof(load64.app_name));
		cmd = &load64;
		cmd_len = sizeof(load64);
	}
	ret = qseecom_cache_clean(&img);
	if (ret) {
		qseecom_dmabuf_unmap(&img);
		return ret;
	}
	mutex_lock(&qseecom.app_lock);
	ret = qseecom_wait_no_app_blocked_locked(true);
	if (!ret) {
		ret = qseecom_scm_call(SCM_SVC_TZSCHEDULER, 1, cmd, cmd_len, &resp);
		if (!ret && (resp.result == QSEOS_RESULT_INCOMPLETE ||
			     resp.result == QSEOS_RESULT_BLOCKED_ON_LISTENER))
			ret = qseecom_process_incomplete(data, &resp, NULL);
	}
	mutex_unlock(&qseecom.app_lock);
	qseecom_cache_invalidate(&img);
	qseecom_dmabuf_unmap(&img);
	if (ret || resp.result != QSEOS_RESULT_SUCCESS)
		return ret ?: -EFAULT;
	*app_id = resp.data;
	return *app_id ? 0 : -EIO;

}

static const char *qseecom_app_name(const char *name)
{
	return !strcmp(name, "keymaste") ? "keymaster" : name;
}

static int qseecom_bind_app(struct qseecom_dev_handle *data, const char *name,
			   u32 id, u32 arch, bool preloaded,
			   struct qseecom_registered_app *new)
{
	struct qseecom_registered_app *app;
	unsigned long flags;
	int ret = 0;

	spin_lock_irqsave(&qseecom.apps_lock, flags);
	app = qseecom_find_app_nolock(name);
	if (data->app_id) {
		if (!app || app->app_id != id || data->app_id != id)
			ret = -EBUSY;
	} else if (app) {
		if (app->app_id != id)
			ret = -EBUSY;
		else if (app->refcnt == U32_MAX)
			ret = -EOVERFLOW;
		else
			app->refcnt++;
	} else {
		app = new;
		app->app_id = id;
		app->refcnt = 1;
		app->arch = arch;
		app->preloaded = preloaded;
		strscpy(app->name, name, sizeof(app->name));
		list_add_tail(&app->list, &qseecom.apps);
	}
	if (!ret) {
		data->app_id = id;
		data->app_arch = app->arch;
		strscpy(data->app_name, app->name, sizeof(data->app_name));
		data->type = QSEE_CLIENT_APP;
	}
	spin_unlock_irqrestore(&qseecom.apps_lock, flags);

	if (app != new)
		kfree(new);
	return ret;
}

static int qseecom_unload_app_locked(struct qseecom_dev_handle *data)
{
	struct qseecom_unload_app_ireq req = {
		.qsee_cmd_id = QSEOS_APP_SHUTDOWN_COMMAND,
		.app_id = data->app_id,
	};
	struct qseecom_command_scm_resp resp = {0};
	struct qseecom_registered_app *app;
	unsigned long flags;
	bool shutdown;
	int ret = 0;

	if (!data->app_id)
		return 0;
	spin_lock_irqsave(&qseecom.apps_lock, flags);
	app = qseecom_find_app_nolock(data->app_name);
	if (!app || app->app_id != data->app_id) {
		spin_unlock_irqrestore(&qseecom.apps_lock, flags);
		return -ENOENT;
	}
	app->refcnt--;
	if (app->refcnt || !strncmp(app->name, "keymaste", 8)) {
		spin_unlock_irqrestore(&qseecom.apps_lock, flags);
		goto clear;
	}
	shutdown = !app->preloaded;
	if (!shutdown)
		list_del(&app->list);
	spin_unlock_irqrestore(&qseecom.apps_lock, flags);

	if (shutdown) {
		mutex_lock(&qseecom.app_lock);
		ret = qseecom_wait_no_app_blocked_locked(!data->abort);
		if (!ret) {
			ret = qseecom_scm_call(SCM_SVC_TZSCHEDULER, 1, &req, sizeof(req), &resp);
			if (!ret)
				ret = qseecom_process_incomplete(data, &resp, NULL);
		}
		mutex_unlock(&qseecom.app_lock);
		if (ret) {
			spin_lock_irqsave(&qseecom.apps_lock, flags);
			if (!data->abort)
				app->refcnt++;
			spin_unlock_irqrestore(&qseecom.apps_lock, flags);
			return ret;
		}
		spin_lock_irqsave(&qseecom.apps_lock, flags);
		list_del(&app->list);
		spin_unlock_irqrestore(&qseecom.apps_lock, flags);
	}
	kfree(app);
clear:
	data->app_id = 0;
	data->app_arch = 0;
	data->type = QSEE_CLIENT_NONE;
	return 0;
}

static int qseecom_unload_app(struct qseecom_dev_handle *data)
{
	int ret;

	mutex_lock(&qseecom.app_lifecycle_lock);
	ret = qseecom_unload_app_locked(data);
	mutex_unlock(&qseecom.app_lifecycle_lock);
	return ret;
}

static int qseecom_lookup_app(const char *name, u32 *id)
{
	const char *canonical = qseecom_app_name(name);
	int ret = qseecom_check_app_exists(canonical, id);

	if (!ret && !*id && strcmp(canonical, name))
		ret = qseecom_check_app_exists(name, id);
	return ret;
}

static int qseecom_load_app(struct qseecom_dev_handle *data, void __user *argp)
{
	struct qseecom_load_img_req req;
	struct qseecom_registered_app *app;
	bool preloaded;
	int ret;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.img_name[MAX_APP_NAME_SIZE - 1] = '\0';
	if (!req.img_name[0] || !req.mdt_len || !req.img_len || req.ifd_data_fd < 0)
		return -EINVAL;
	if (data->app_id || data->type == QSEE_CLIENT_LISTENER)
		return -EBUSY;

	app = kzalloc(sizeof(*app), GFP_KERNEL);
	if (!app)
		return -ENOMEM;

	mutex_lock(&qseecom.app_lifecycle_lock);
	ret = qseecom_lookup_app(req.img_name, &req.app_id);
	preloaded = !ret && req.app_id;
	if (!ret && !preloaded)
		ret = qseecom_start_app(data, &req, &req.app_id);
	if (ret) {
		kfree(app);
		goto out;
	}
	ret = qseecom_bind_app(data, qseecom_app_name(req.img_name),
			       req.app_id, req.app_arch, preloaded, app);
	if (!ret && copy_to_user(argp, &req, sizeof(req))) {
		qseecom_unload_app_locked(data);
		ret = -EFAULT;
	}
out:
	mutex_unlock(&qseecom.app_lifecycle_lock);
	return ret;
}

static int qseecom_query_app_loaded(struct qseecom_dev_handle *data,
				    void __user *argp)
{
	struct qseecom_qseos_app_load_query req;
	struct qseecom_registered_app *app;
	bool already_bound = data->app_id;
	int ret;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.app_name[MAX_APP_NAME_SIZE - 1] = '\0';
	if (!req.app_name[0] || data->type == QSEE_CLIENT_LISTENER)
		return -EINVAL;

	mutex_lock(&qseecom.app_lifecycle_lock);
	ret = qseecom_lookup_app(req.app_name, &req.app_id);
	if (ret || !req.app_id)
		goto out;
	app = kzalloc(sizeof(*app), GFP_KERNEL);
	if (!app) {
		ret = -ENOMEM;
		goto out;
	}
	ret = qseecom_bind_app(data, qseecom_app_name(req.app_name),
			       req.app_id, 0, true, app);
	if (ret)
		goto out;
	req.app_arch = data->app_arch;
	if (copy_to_user(argp, &req, sizeof(req))) {
		if (!already_bound)
			qseecom_unload_app_locked(data);
		ret = -EFAULT;
	} else {
		ret = -EEXIST;
	}
out:
	mutex_unlock(&qseecom.app_lifecycle_lock);
	return ret;
}

static int qseecom_get_version(void __user *argp)
{
	struct qseecom_qseos_version_req req = {0};

	req.qseos_version = qseecom.qseos_version;
	return copy_to_user(argp, &req, sizeof(req)) ? -EFAULT : 0;
}

/*
 * SM8250 declares qcom,no-clock-support in DT because CE clocks are not voted
 * from HLOS. Match 4.19 qseecom semantics so QSEECom_set_bandwidth() and bus
 * scaling requests succeed as validated no-ops instead of failing with -EOPNOTSUPP.
 */
static int qseecom_perf_ioctl(struct qseecom_dev_handle *data, unsigned int cmd)
{
	if (!qseecom.no_clock_support)
		return -EOPNOTSUPP;

	if (cmd == QSEECOM_IOCTL_SET_BUS_SCALING_REQ)
		return 0;

	if (data->type == QSEE_CLIENT_LISTENER)
		return -EINVAL;
	if (data->type == QSEE_CLIENT_APP && !data->app_id)
		return -EINVAL;
	if (cmd == QSEECOM_IOCTL_PERF_DISABLE_REQ &&
	    data->type != QSEE_CLIENT_APP)
		return -EINVAL;

	return 0;
}

static long qseecom_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct qseecom_dev_handle *data = file->private_data;
	void __user *argp = (void __user *)arg;
	bool lock_client = cmd != QSEECOM_IOCTL_RECEIVE_REQ &&
		cmd != QSEECOM_IOCTL_SEND_RESP_REQ &&
		cmd != QSEECOM_IOCTL_SEND_MODFD_RESP &&
		cmd != QSEECOM_IOCTL_SEND_MODFD_RESP_64;
	bool need_txn = cmd == QSEECOM_IOCTL_REGISTER_LISTENER_REQ ||
		cmd == QSEECOM_IOCTL_UNREGISTER_LISTENER_REQ ||
		cmd == QSEECOM_IOCTL_SEND_CMD_REQ ||
		cmd == QSEECOM_IOCTL_SEND_MODFD_CMD_REQ ||
		cmd == QSEECOM_IOCTL_SEND_MODFD_CMD_64_REQ ||
		cmd == QSEECOM_IOCTL_LOAD_APP_REQ ||
		cmd == QSEECOM_IOCTL_UNLOAD_APP_REQ ||
		cmd == QSEECOM_IOCTL_APP_LOADED_QUERY_REQ ||
		cmd == QSEECOM_QTEEC_IOCTL_OPEN_SESSION_REQ ||
		cmd == QSEECOM_QTEEC_IOCTL_CLOSE_SESSION_REQ ||
		cmd == QSEECOM_QTEEC_IOCTL_INVOKE_MODFD_CMD_REQ ||
		cmd == QSEECOM_QTEEC_IOCTL_REQUEST_CANCELLATION_REQ;
	int ret = -ENOTTY;

	if (!data || atomic_read(&qseecom.state) != QSEECOM_STATE_READY)
		return -ENODEV;
	if (need_txn) {
		ret = qseecom_txn_enter(true);
		if (ret)
			return ret;
	}
	atomic_inc(&data->ioctl_count);
	if (lock_client)
		mutex_lock(&data->client_lock);

	switch (cmd) {
	case QSEECOM_IOCTL_REGISTER_LISTENER_REQ:
		ret = qseecom_register_listener(data, argp);
		break;
	case QSEECOM_IOCTL_UNREGISTER_LISTENER_REQ:
		ret = qseecom_unregister_listener(data);
		break;
	case QSEECOM_IOCTL_RECEIVE_REQ:
		ret = qseecom_receive_req(data);
		break;
	case QSEECOM_IOCTL_SEND_RESP_REQ:
		ret = qseecom_send_resp(data);
		break;
	case QSEECOM_IOCTL_SEND_MODFD_RESP:
		ret = qseecom_send_modfd_resp(data, argp, false);
		break;
	case QSEECOM_IOCTL_SEND_MODFD_RESP_64:
		ret = qseecom_send_modfd_resp(data, argp, true);
		break;
	case QSEECOM_IOCTL_SEND_CMD_REQ:
		ret = qseecom_send_cmd(data, argp);
		break;
	case QSEECOM_IOCTL_SEND_MODFD_CMD_REQ:
		ret = qseecom_send_modfd_cmd(data, argp, false);
		break;
	case QSEECOM_IOCTL_SEND_MODFD_CMD_64_REQ:
		ret = qseecom_send_modfd_cmd(data, argp, true);
		break;
	case QSEECOM_IOCTL_SET_MEM_PARAM_REQ:
		ret = qseecom_set_client_mem_param(data, argp);
		break;
	case QSEECOM_IOCTL_LOAD_APP_REQ:
		ret = qseecom_load_app(data, argp);
		break;
	case QSEECOM_IOCTL_UNLOAD_APP_REQ:
		ret = qseecom_unload_app(data);
		break;
	case QSEECOM_IOCTL_APP_LOADED_QUERY_REQ:
		ret = qseecom_query_app_loaded(data, argp);
		break;
	case QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ:
		ret = qseecom_get_version(argp);
		break;
	case QSEECOM_IOCTL_PERF_ENABLE_REQ:
	case QSEECOM_IOCTL_PERF_DISABLE_REQ:
	case QSEECOM_IOCTL_SET_BUS_SCALING_REQ:
		ret = qseecom_perf_ioctl(data, cmd);
		break;
	case QSEECOM_QTEEC_IOCTL_OPEN_SESSION_REQ:
		ret = qseecom_qteec_issue_modfd(data, argp, QSEOS_TEE_OPEN_SESSION);
		break;
	case QSEECOM_QTEEC_IOCTL_CLOSE_SESSION_REQ:
		ret = qseecom_qteec_close_session(data, argp);
		break;
	case QSEECOM_QTEEC_IOCTL_INVOKE_MODFD_CMD_REQ:
		ret = qseecom_qteec_issue_modfd(data, argp, QSEOS_TEE_INVOKE_COMMAND);
		break;
	case QSEECOM_QTEEC_IOCTL_REQUEST_CANCELLATION_REQ:
		ret = qseecom_qteec_issue_modfd(data, argp, QSEOS_TEE_REQUEST_CANCELLATION);
		break;
	case QSEECOM_IOCTL_LOAD_EXTERNAL_ELF_REQ:
	case QSEECOM_IOCTL_UNLOAD_EXTERNAL_ELF_REQ:
	case QSEECOM_IOCTL_SEND_CMD_SERVICE_REQ:
	case QSEECOM_IOCTL_CREATE_KEY_REQ:
	case QSEECOM_IOCTL_WIPE_KEY_REQ:
	case QSEECOM_IOCTL_SAVE_PARTITION_HASH_REQ:
	case QSEECOM_IOCTL_IS_ES_ACTIVATED_REQ:
	case QSEECOM_IOCTL_UPDATE_KEY_USER_INFO_REQ:
	case QSEECOM_IOCTL_MDTP_CIPHER_DIP_REQ:
	case QSEECOM_IOCTL_GET_CE_PIPE_INFO:
	case QSEECOM_IOCTL_FREE_CE_PIPE_INFO:
	case QSEECOM_IOCTL_QUERY_CE_PIPE_INFO:
	case QSEECOM_IOCTL_SET_ICE_INFO:
	case QSEECOM_IOCTL_FBE_CLEAR_KEY:
		ret = -EOPNOTSUPP;
		break;
	default:
		ret = -ENOTTY;
		break;
	}

	if (lock_client)
		mutex_unlock(&data->client_lock);
	atomic_dec(&data->ioctl_count);
	wake_up_interruptible(&data->abort_wq);
	if (need_txn)
		qseecom_txn_exit();
	return ret;
}

static int qseecom_open(struct inode *inode, struct file *file)
{
	struct qseecom_dev_handle *data;

	if (atomic_read(&qseecom.state) != QSEECOM_STATE_READY)
		return -ENODEV;
	data = kzalloc(sizeof(*data), GFP_KERNEL);
	if (!data)
		return -ENOMEM;
	init_waitqueue_head(&data->abort_wq);
	atomic_set(&data->ioctl_count, 0);
	mutex_init(&data->client_lock);
	data->sginfo = qseecom_tzbuf_alloc(SGLISTINFO_TABLE_SIZE,
					    &data->sg_shm.paddr, &data->sg_shm);
	if (!data->sginfo) {
		kfree(data);
		return -ENOMEM;
	}
	file->private_data = data;
	return 0;
}

static int qseecom_release(struct inode *inode, struct file *file)
{
	struct qseecom_dev_handle *data = file->private_data;
	bool need_txn;

	if (!data)
		return 0;
	data->abort = 1;
	need_txn = (data->type == QSEE_CLIENT_LISTENER && data->listener_id) ||
		   (data->type == QSEE_CLIENT_APP && data->app_id);
	if (need_txn)
		qseecom_txn_enter(false);
	if (data->type == QSEE_CLIENT_LISTENER && data->listener_id)
		qseecom_unregister_listener(data);
	if (data->type == QSEE_CLIENT_APP && data->app_id)
		qseecom_unload_app(data);
	if (need_txn)
		qseecom_txn_exit();
	qseecom_dmabuf_unmap(&data->sb);
	qtee_shmbridge_free_shm(&data->sg_shm);
	kfree(data);
	return 0;
}

#ifdef CONFIG_COMPAT
static long qseecom_compat_ioctl(struct file *file, unsigned int cmd,
				 unsigned long arg)
{
	/* Native AArch64 layout first; compat decoding is an explicit r47 follow-up. */
	return -ENOTTY;
}
#else
#define qseecom_compat_ioctl NULL
#endif

static const struct file_operations qseecom_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = qseecom_ioctl,
	.compat_ioctl = qseecom_compat_ioctl,
	.open = qseecom_open,
	.release = qseecom_release,
};

static int qseecom_query_feature(u32 feature, u32 *version)
{
	struct qseecom_command_scm_resp resp = {0};
	int ret;

	mutex_lock(&qseecom.app_lock);
	ret = qseecom_scm_call(SCM_SVC_INFO, 3, &feature, sizeof(feature), &resp);
	mutex_unlock(&qseecom.app_lock);
	if (!ret)
		*version = resp.result;
	return ret;
}

static int qseecom_register_memory_bridges(void)
{
	u32 vmids[] = { VMID_HLOS };
	u32 perms[] = { PERM_READ | PERM_WRITE };
	int i, ret;

	for (i = 0; i < QSEECOM_MEM_NR; i++) {
		if (!qseecom_mem_region_valid(i))
			return -ENODEV;
		ret = qtee_shmbridge_register(qseecom_mem_region_base(i),
				qseecom_mem_region_size(i), vmids, perms, 1,
				PERM_READ | PERM_WRITE, &qseecom.bridge_handles[i]);
		if (ret)
			return ret;
	}
	return 0;
}

static void qseecom_unregister_memory_bridges(void)
{
	int i;

	for (i = QSEECOM_MEM_NR - 1; i >= 0; i--)
		if (qseecom.bridge_handles[i] &&
		    !qtee_shmbridge_deregister(qseecom.bridge_handles[i]))
			qseecom.bridge_handles[i] = 0;
}

static int qseecom_init_control(struct platform_device *pdev)
{
	u32 version = 0;
	int ret;

	INIT_LIST_HEAD(&qseecom.listeners);
	INIT_LIST_HEAD(&qseecom.apps);
	mutex_init(&qseecom.listener_lock);
	mutex_init(&qseecom.app_lock);
	mutex_init(&qseecom.app_lifecycle_lock);
	spin_lock_init(&qseecom.apps_lock);
	init_waitqueue_head(&qseecom.send_resp_wq);
	init_waitqueue_head(&qseecom.app_block_wq);
	qseecom.app_block_ref_cnt = 0;
	spin_lock_init(&qseecom.txn_lock);
	atomic_set(&qseecom.active_txns, 0);
	atomic_set(&qseecom.suspending, 0);
	init_waitqueue_head(&qseecom.idle_wq);
	atomic_set(&qseecom.state, QSEECOM_STATE_NOT_READY);
	qseecom.qseos_version = QSEOS_VERSION_14;
	qseecom.qsee_version = QSEEE_VERSION_00;

	ret = qseecom_query_feature(10, &qseecom.qsee_version);
	if (ret)
		return ret;
	ret = qseecom_query_feature(FEATURE_ID_WHITELIST, &version);
	qseecom.whitelist = !ret &&
		version >= MAKE_WHITELIST_VERSION(1, 0, 0);
	if (of_property_read_u32(pdev->dev.of_node,
			"qcom,qsee-reentrancy-support", &qseecom.reentrancy))
		qseecom.reentrancy = 0;
	qseecom.appsbl_qseecom = of_property_read_bool(pdev->dev.of_node,
			"qcom,appsbl-qseecom-support");
	qseecom.no_clock_support = of_property_read_bool(pdev->dev.of_node,
			"qcom,no-clock-support");
	pr_info("QSEE version=0x%x whitelist=%d reentrancy=%u no_clock=%d\n",
		qseecom.qsee_version, qseecom.whitelist, qseecom.reentrancy,
		qseecom.no_clock_support);
	return 0;
}

static void qseecom_destroy_chrdev(void)
{
	if (qseecom.chrdev) {
		device_destroy(qseecom.class, qseecom.devno);
		qseecom.chrdev = NULL;
	}
	if (qseecom.cdev_added) {
		cdev_del(&qseecom.cdev);
		qseecom.cdev_added = false;
	}
	if (qseecom.class) {
		class_destroy(qseecom.class);
		qseecom.class = NULL;
	}
	if (qseecom.devno)
		unregister_chrdev_region(qseecom.devno, 1);
	qseecom.devno = 0;
}

static int qseecom_publish_chrdev(struct platform_device *pdev)
{
	int ret;

	ret = alloc_chrdev_region(&qseecom.devno, 0, 1, QSEECOM_DEV);
	if (ret)
		return ret;
	qseecom.class = class_create(THIS_MODULE, QSEECOM_DEV);
	if (IS_ERR(qseecom.class)) {
		ret = PTR_ERR(qseecom.class);
		qseecom.class = NULL;
		goto err;
	}
	cdev_init(&qseecom.cdev, &qseecom_fops);
	qseecom.cdev.owner = THIS_MODULE;
	ret = cdev_add(&qseecom.cdev, qseecom.devno, 1);
	if (ret)
		goto err;
	qseecom.cdev_added = true;

	qseecom.dev = &pdev->dev;
	ret = dma_set_mask(qseecom.dev, U64_MAX);
	if (ret)
		goto err;
	atomic_set(&qseecom.state, QSEECOM_STATE_READY);
	qseecom.chrdev = device_create(qseecom.class, NULL, qseecom.devno,
				       NULL, QSEECOM_DEV);
	if (IS_ERR(qseecom.chrdev)) {
		ret = PTR_ERR(qseecom.chrdev);
		qseecom.chrdev = NULL;
		atomic_set(&qseecom.state, QSEECOM_STATE_NOT_READY);
		goto err;
	}
	return 0;
err:
	qseecom_destroy_chrdev();
	return ret;
}

/*
 * The default bridge pool belongs to qcom-scm.ko.  It exists only once that
 * module's shared_memory_bridge driver has probed via /firmware/qtee_shmbridge;
 * without it every TZ buffer allocation fails.
 */
static int qseecom_bridge_pool_ready(void)
{
	struct qtee_shm shm = {0};
	int ret = qtee_shmbridge_allocate_shm(PAGE_SIZE, &shm);

	if (ret)
		return ret;
	qtee_shmbridge_free_shm(&shm);
	return 0;
}

static int qseecom_probe(struct platform_device *pdev)
{
	int ret;

	mutex_lock(&qseecom_publish_lock);
	if (!qcom_scm_is_available()) {
		ret = dev_err_probe(&pdev->dev, -EPROBE_DEFER,
				    "vendor SCM not available\n");
		goto out;
	}
	ret = qseecom_bridge_pool_ready();
	if (ret) {
		dev_err(&pdev->dev, "QTEE default bridge pool unavailable: %d\n",
			ret);
		ret = -EPROBE_DEFER;
		goto out;
	}
	dev_info(&pdev->dev, "using vendor SCM module, shmbridge enabled=%d\n",
		 qtee_shmbridge_is_enabled());
	ret = dma_set_mask(&pdev->dev, U64_MAX);
	if (ret)
		goto out;
	ret = qseecom_mem_init(&pdev->dev);
	if (ret) {
		dev_err_probe(&pdev->dev, ret, "QSEE memory setup failed\n");
		goto out;
	}
	ret = qseecom_init_control(pdev);
	if (ret) {
		dev_err_probe(&pdev->dev, ret, "QSEE feature query failed\n");
		goto out;
	}
	ret = qseecom_register_memory_bridges();
	if (ret) {
		dev_err_probe(&pdev->dev, ret,
			      "QSEE reserved memory registration failed\n");
		goto err_bridge;
	}
	ret = qseecom_ion_register();
	if (ret)
		goto err_bridge;
	qseecom.txn_ws = wakeup_source_register(&pdev->dev, "qseecom_txn");
	if (!qseecom.txn_ws)
		dev_warn(&pdev->dev, "failed to register qseecom_txn wakeup source\n");
	qseecom.pm_nb.notifier_call = qseecom_pm_notifier;
	qseecom.pm_nb.priority = 0;
	ret = register_pm_notifier(&qseecom.pm_nb);
	if (ret) {
		dev_warn(&pdev->dev, "failed to register PM notifier: %d\n", ret);
	} else {
		qseecom.pm_nb_registered = true;
	}
	ret = qseecom_publish_chrdev(pdev);
	if (ret) {
		if (qseecom.pm_nb_registered) {
			unregister_pm_notifier(&qseecom.pm_nb);
			qseecom.pm_nb_registered = false;
		}
		if (qseecom.txn_ws) {
			wakeup_source_unregister(qseecom.txn_ws);
			qseecom.txn_ws = NULL;
		}
		qseecom_ion_unregister();
		goto err_bridge;
	}
	goto out;

err_bridge:
	qseecom_unregister_memory_bridges();
out:
	mutex_unlock(&qseecom_publish_lock);
	return ret;
}

static const struct of_device_id qseecom_match[] = {
	{ .compatible = "qcom,qseecom" },
	{}
};
MODULE_DEVICE_TABLE(of, qseecom_match);

/*
 * No remove/module_exit: the QSEE dma-buf heaps cannot be unregistered, so
 * the module is permanent once loaded and the device cannot be unbound.
 */
static struct platform_driver qseecom_driver = {
	.probe = qseecom_probe,
	.driver = {
		.name = "qseecom",
		.of_match_table = qseecom_match,
		.suppress_bind_attrs = true,
	},
};

static int __init qseecom_init(void)
{
	return platform_driver_register(&qseecom_driver);
}

module_init(qseecom_init);
MODULE_LICENSE("GPL v2");
MODULE_DESCRIPTION("Qualcomm legacy QSEECOM userspace transport");
