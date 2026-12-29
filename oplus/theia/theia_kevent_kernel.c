// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2018-2020 Oplus. All rights reserved.
 */

#include <linux/version.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/netlink.h>
#include <net/net_namespace.h>
#include <linux/proc_fs.h>
#include <net/sock.h>
#include <linux/uaccess.h>
#include <linux/genetlink.h>
#include <net/genetlink.h>
#include "powerkey_monitor.h"
#include "theia_kevent_kernel.h"

#define NLA_DATA(na) ((char *)((char *)(na) + NLA_HDRLEN))
#define NLA_PAYLOAD(len) ((len) - NLA_HDRLEN)

static u32 theia_kevent_pid = (u32)-1;
static DEFINE_MUTEX(theia_kevent_mutex);

#define THEIA_KEVENT_DEBUG_PRINTK(a, arg...) \
	pr_info("[theia_kevent]: " a, ##arg)

static int theia_kevent_receive_from_user(struct sk_buff *skb,
					  struct genl_info *info);

static const struct genl_ops theia_genl_ops[] = {
	{
		.cmd = THEIA_CMD_DOWNLINK,
		.flags = 0,
		.doit = theia_kevent_receive_from_user,
		.dumpit = NULL,
	},
};

static struct genl_family theia_genl_family = {
	.id = GENL_ID_GENERATE,
	.hdrsize = 0,
	.name = THEIA_FAMILY_NAME,
	.version = THEIA_FAMILY_VERSION,
	.maxattr = THEIA_ATTR_TYPE_MAX,
	.ops = theia_genl_ops,
	.n_ops = ARRAY_SIZE(theia_genl_ops),
};

static int theia_kevent_receive_from_user(struct sk_buff *skb,
					  struct genl_info *info)
{
	struct nlmsghdr *nlhdr;
	struct genlmsghdr *genlhdr;
	struct nlattr *nla;
	char *pdata = NULL;
	char *payload = NULL;
	uint32_t size = 0;
	int attrlen;

	if (!skb || skb->len < NLMSG_HDRLEN + GENL_HDRLEN)
		return -EINVAL;

	nlhdr = nlmsg_hdr(skb);
	if (nlhdr->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN ||
	    nlhdr->nlmsg_len > skb->len)
		return -EINVAL;

	genlhdr = nlmsg_data(nlhdr);
	attrlen = nlhdr->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN;
	if (attrlen < NLA_HDRLEN)
		return -EINVAL;

	nla = genlmsg_data(genlhdr);
	if (nla->nla_len < NLA_HDRLEN || nla->nla_len > attrlen)
		return -EINVAL;

	payload = NLA_DATA(nla);
	size = NLA_PAYLOAD(nla->nla_len);
	if (size == 0 || size > MAX_PAYLOAD_DATASIZE)
		return -EINVAL;

	pdata = kmalloc(size + 1, GFP_KERNEL);
	if (!pdata)
		return -ENOMEM;

	memcpy(pdata, payload, size);
	pdata[size] = '\0';
	THEIA_KEVENT_DEBUG_PRINTK("receive pdata:%s\n", pdata);

	if (!strcmp(pdata, THEIA_KEVENT_MODULE)) {
		mutex_lock(&theia_kevent_mutex);
		theia_kevent_pid = nlhdr->nlmsg_pid;
		mutex_unlock(&theia_kevent_mutex);
		THEIA_KEVENT_DEBUG_PRINTK("theia_kevent_pid is %u\n", theia_kevent_pid);
	}

	kfree(pdata);
	return THEIA_OK;
}

static inline int genl_msg_prepare_usr_msg(unsigned char cmd,
					   size_t size, pid_t pid,
					   struct sk_buff **skbp)
{
	struct sk_buff *skb;

	skb = genlmsg_new(size, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;

	if (!genlmsg_put(skb, pid, 0, &theia_genl_family, 0, cmd)) {
		nlmsg_free(skb);
		return -EMSGSIZE;
	}
	*skbp = skb;
	return 0;
}

static inline int genl_msg_mk_usr_msg(struct sk_buff *skb, int type,
				      void *data, int len)
{
	return nla_put(skb, type, len, data);
}

static int theia_kevent_send_to_user(struct theia_kevent_packet *userinfo,
				     enum theia_attr_type type)
{
	int ret;
	size_t payload_size;
	size_t size;
	struct sk_buff *skb;
	void *head;

	if (theia_kevent_pid == (u32)-1) {
		pr_debug("[theia_kevent]: theia_kevent_pid is unset, skipping send\n");
		return -ENOTCONN;
	}

	if (userinfo->len >= MAX_PAYLOAD_DATASIZE) {
		pr_warn("[theia_kevent]: payload_length %zu out of range\n", userinfo->len);
		return -EINVAL;
	}

	payload_size = sizeof(struct theia_kevent_packet) + userinfo->len;
	size = nla_total_size(payload_size);
	ret = genl_msg_prepare_usr_msg(THEIA_CMD_UPLINK, size, theia_kevent_pid, &skb);
	if (ret)
		return ret;

	ret = genl_msg_mk_usr_msg(skb, type, userinfo, payload_size);
	if (ret) {
		kfree_skb(skb);
		return ret;
	}

	head = genlmsg_data(nlmsg_data(nlmsg_hdr(skb)));
	genlmsg_end(skb, head);

	ret = genlmsg_unicast(&init_net, skb, theia_kevent_pid);
	if (ret < 0) {
		pr_debug("[theia_kevent]: send failed=%d pid=%u\n", ret, theia_kevent_pid);
		return ret;
	}

	return 0;
}

void SendTheiaKevent(int type, char *log_tag, char *event_id, char *payload)
{
	struct theia_kevent_packet *user_msg_info;
	size_t len, size;
	int ret;

	if (!log_tag || !event_id || !payload)
		return;

	len = strnlen(payload, MAX_PAYLOAD_DATASIZE - 1);
	size = sizeof(struct theia_kevent_packet) + len + 1;

	mutex_lock(&theia_kevent_mutex);
	user_msg_info = kzalloc(size, GFP_KERNEL);
	if (!user_msg_info) {
		mutex_unlock(&theia_kevent_mutex);
		return;
	}

	strscpy(user_msg_info->tag, log_tag, sizeof(user_msg_info->tag));
	strscpy(user_msg_info->event_id, event_id, sizeof(user_msg_info->event_id));
	user_msg_info->len = len + 1;
	memcpy(user_msg_info->data, payload, len);
	user_msg_info->data[len] = '\0';

	ret = theia_kevent_send_to_user(user_msg_info, type);
	if (ret && ret != -ENOTCONN)
		pr_debug("[theia_kevent]: SendTheiaKevent failed: %d\n", ret);

	kfree(user_msg_info);
	mutex_unlock(&theia_kevent_mutex);
}

void SendDcsTheiaKevent(char *log_tag, char *event_id, char *logmap)
{
	SendTheiaKevent(THEIA_ATTR_TYPE_DCS_MSG, log_tag, event_id, logmap);
}

int theia_kevent_module_init(void)
{
	int ret;

	ret = genl_register_family(&theia_genl_family);
	if (ret) {
		pr_err("[theia_kevent]: genl register family failed, ret=%d\n", ret);
		return ret;
	}

	THEIA_KEVENT_DEBUG_PRINTK("genl register family success\n");
	return 0;
}

void theia_kevent_module_exit(void)
{
	genl_unregister_family(&theia_genl_family);
	THEIA_KEVENT_DEBUG_PRINTK("theia_kevent exit\n");
}
