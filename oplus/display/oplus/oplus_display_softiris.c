// SPDX-License-Identifier: GPL-2.0-only
/*
 * Lightweight Pixelworks SoftIris DRM ioctl handler for SM8250 Linux 5.15.
 *
 * Exposes DRM_IOCTL_MSM_IRIS_OPERATE_CONF (0x50) capability reporting so
 * ColorOS libpwirisfeature / libpwirissoft can detect pxlw,soft-iris-enable
 * panels (feature bit 5 = 0x20) and drive DSPP 3D GAMUT / GC / IGC calibration.
 */

#include <linux/bitops.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/uaccess.h>
#include <drm/drm_crtc.h>
#include <drm/drm_vblank.h>
#include <drm/msm_drm_iris.h>

#include "dsi_display.h"
#include "dsi_drm.h"
#include "dsi_panel.h"
#include "oplus_display_softiris.h"

#define OPLUS_IRIS_CHIP_VERSION		33
#define OPLUS_IRIS_WAIT_VSYNC		132
#define OPLUS_IRISSOFT_VER		5

static bool oplus_softiris_is_supported(struct dsi_display *display)
{
	if (!display)
		return false;

	if (display->pdev && display->pdev->dev.of_node &&
	    of_property_read_bool(display->pdev->dev.of_node,
				  "pxlw,soft-iris-enable"))
		return true;

	if (display->panel_node &&
	    of_property_read_bool(display->panel_node,
				  "pxlw,soft-iris-enable"))
		return true;

	if (display->panel && display->panel->panel_of_node &&
	    of_property_read_bool(display->panel->panel_of_node,
				  "pxlw,soft-iris-enable"))
		return true;

	return false;
}

static int oplus_softiris_wait_vsync(struct dsi_display *display)
{
	struct drm_encoder *drm_enc;
	struct drm_crtc *crtc;
	int ret;

	if (!display || !display->bridge)
		return -ENOLINK;

	drm_enc = READ_ONCE(display->bridge->base.encoder);
	if (!drm_enc)
		return -ENOLINK;

	crtc = READ_ONCE(drm_enc->crtc);
	if (!crtc)
		return -ENOLINK;

	ret = drm_crtc_vblank_get(crtc);
	if (ret)
		return -ENOLINK;

	drm_wait_one_vblank(crtc->dev, drm_crtc_index(crtc));
	drm_crtc_vblank_put(crtc);

	return 0;
}

int oplus_ioctl_iris_operate_conf(struct drm_device *dev, void *data,
		struct drm_file *file)
{
	struct msm_iris_operate_value *argp = data;
	struct dsi_display *display;
	u32 parent_type;
	u32 child_type;
	u32 val = 0;

	if (!argp)
		return -EINVAL;

	display = get_main_display();
	if (!oplus_softiris_is_supported(display))
		return -EINVAL;

	parent_type = argp->type & 0xff;
	child_type = (argp->type >> 8) & 0xff;

	switch (parent_type) {
	case IRIS_OPRT_CONFIGURE_NEW_GET:
		if (child_type != OPLUS_IRIS_CHIP_VERSION)
			return -EPERM;
		if (!argp->count || !argp->values)
			return -EINVAL;
		if (copy_from_user(&val, (void __user *)argp->values,
				   sizeof(val)))
			return -EFAULT;
		if (val == 1)
			val = 0;
		else {
			val = BIT(OPLUS_IRISSOFT_VER);
			pr_info_once("oplus_softiris: reporting IRISSOFT capability 0x%x\n",
				     val);
		}
		if (copy_to_user((void __user *)argp->values, &val,
				 sizeof(val)))
			return -EFAULT;
		return 0;

	case IRIS_OPRT_CONFIGURE:
		if (child_type == OPLUS_IRIS_WAIT_VSYNC)
			return oplus_softiris_wait_vsync(display);
		if (child_type == OPLUS_IRIS_CHIP_VERSION)
			return 0;
		return -EPERM;

	case IRIS_OPRT_CONFIGURE_NEW:
		if (child_type == OPLUS_IRIS_WAIT_VSYNC)
			return 0;
		return -EPERM;

	default:
		return -EINVAL;
	}
}

int oplus_ioctl_iris_operate_tool(struct drm_device *dev, void *data,
		struct drm_file *file)
{
	return -EINVAL;
}
