/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Lightweight Pixelworks SoftIris DRM ioctl shim for SM8250 5.15 display.
 */

#ifndef _OPLUS_DISPLAY_SOFTIRIS_H_
#define _OPLUS_DISPLAY_SOFTIRIS_H_

struct drm_device;
struct drm_file;

int oplus_ioctl_iris_operate_conf(struct drm_device *dev, void *data,
		struct drm_file *file);
int oplus_ioctl_iris_operate_tool(struct drm_device *dev, void *data,
		struct drm_file *file);

#endif /* _OPLUS_DISPLAY_SOFTIRIS_H_ */
