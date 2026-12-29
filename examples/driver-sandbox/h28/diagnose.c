/* SPDX-License-Identifier: GPL-3.0-only */
/* Explain the validated snapshot. Never create a binding or infer a
 * device function from its name, IDs or endpoint shapes. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define snprint snprintf
#endif
#include "h28.h"

typedef struct Finding Finding;
struct Finding {
	char *reason, *capability, *help;
};

static void
explain(Finding *f, char *reason, char *help)
{
	f->reason = reason;
	f->help = help;
}

/* Describe a necessary condition that fails. The full H11 probe is
 * authoritative even when all the visible interface fields look right. */
static void
unsupported(Finding *f, H26Interface *a, int count)
{
	switch(a->family){
	case 255:
		explain(f, "vendor-protocol", "Vendor-specific interface. Ask the driver team to review its protocol.");
		break;
	case 3:
		if(a->subclass != 1 || (a->protocol != Keyboard && a->protocol != Pointer))
			explain(f, "hid-protocol", "This lab supports only boot keyboard and pointer HID interfaces.");
		else if(a->interrupt != 1 || a->in != 1 || a->out)
			explain(f, "hid-endpoints", "The HID driver needs one interrupt IN endpoint and no other data endpoint.");
		else
			explain(f, "hid-layout", "The full device failed HID discovery. Review all interfaces and HID descriptors.");
		break;
	case 8:
		if(a->subclass != 6 || a->protocol != 80)
			explain(f, "storage-protocol", "The capacity driver requires transparent SCSI with bulk-only transport.");
		else if(count != 1)
			explain(f, "storage-composite", "The capacity driver requires a device with only one interface.");
		else if(a->bulk != 2 || a->in != 1 || a->out != 1)
			explain(f, "storage-endpoints", "The capacity driver needs one bulk IN and one bulk OUT endpoint.");
		else
			explain(f, "storage-layout", "The full device failed storage discovery. Review its configuration and endpoints.");
		break;
	default:
		explain(f, "unsupported-class", "No lab driver handles this interface class. Share its codes with the driver team.");
		break;
	}
}

static void
diagnose(Finding *f, H27Device *dev, H4Registry *packages, int i)
{
	H26Interface *a;
	H27Choice *c;
	int k;

	a = dev->inventory.iface+i;
	c = dev->iface+i;
	f->capability = "unknown";
	if(!strcmp(dev->inventory.candidate, "none")){
		unsupported(f, a, dev->inventory.count);
		return;
	}
	if(a->family == 255){
		explain(f, "no-report", "This vendor interface has no eligible HID report. Review the other interfaces separately.");
		return;
	}
	if(a->family == 8)
		f->capability = "read-capacity";
	else if(a->family == 3 && (a->protocol == Keyboard || a->protocol == Pointer))
		f->capability = h4cap(a->protocol);
	else{
		unsupported(f, a, dev->inventory.count);
		return;
	}
	if(!packages){
		explain(f, "hardware-only", "Package checks skipped. Run diagnose with a valid registry to check candidates.");
		return;
	}
	if(c->profile){
		f->capability = c->capability;
		explain(f, c->reason, "Candidate only. Use guard for a fresh review before granting access.");
		return;
	}
	if(!strcmp(c->reason, "no-package")){
		/* H4 already filtered by role and ID. With no match, a package
		 * for this same role can only target another vendor/product. */
		for(k = 0; k < packages->count; k++)
			if(packages->items[k].profile == a->protocol){
				explain(f, "different-id", "Installed packages for this role target other devices. Review a matching package.");
				return;
			}
		explain(f, "no-package", "No package for this role is installed. Review a package for the stated capability.");
		return;
	}
	explain(f, "module-unavailable", "Check the module file, approved bytes and protocol. Retry after review.");
}

char*
h28reason(H27Device *dev, H4Registry *packages, int i)
{
	Finding f;

	diagnose(&f, dev, packages, i);
	return f.reason;
}

int
h28show(H27Device *dev, H4Registry *packages, int slot, int group, int hub, int port)
{
	H26Interface *a;
	H27Choice *c;
	Finding f;
	int i, n;
	char buf[512];

	for(i = 0; i < dev->inventory.count; i++){
		a = dev->inventory.iface+i;
		c = dev->iface+i;
		diagnose(&f, dev, packages, i);
		n = snprint(buf, sizeof buf, "H28_DIAG slot=%d group=%d hub=%d port=%d interface=%d "
			"family=%s class=%d subclass=%d protocol=%d in=%d out=%d bulk=%d interrupt=%d iso=%d "
			"reason=%s capability=%s%s%s\nH28_HELP %s\n",
			slot, group, hub, port, i, h26family(a->family), a->family, a->subclass, a->protocol,
			a->in, a->out, a->bulk, a->interrupt, a->iso, f.reason, f.capability,
			c->profile ? " package=" : "", c->profile ? c->package : "", f.help);
		if(n <= 0 || n >= (int)sizeof buf || write(1, buf, n) != n)
			return 0;
	}
	return 1;
}
