/* SPDX-License-Identifier: GPL-3.0-only */
/* An advisory result uses only the validated configuration and the
 * caller's private registry snapshot. Never fabricate an H8 binding. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define snprint snprintf
#endif
#include "h27.h"

int
h27read(H4Registry *registry, int id, int hub, int port, H27Device *out)
{
	H26Device *inventory;
	H11Probe *sample;
	H8Device dev;
	H8Interface *f;
	H4Package *pkg;
	H20Profile *profile;
	H27Choice *choice;
	int i;

	memset(out, 0, sizeof *out);
	/* A hardware-only diagnosis deliberately skips every package and
	 * module lookup. Keep the same two observations in either mode. */
	inventory = &out->inventory;
	sample = &out->probe;
	if(!h26snapshot(id, hub, port, inventory, sample))
		return 0;
	if(!registry)
		return 1;
	if(!strcmp(inventory->candidate, "storage.capacity.v1")){
		choice = out->iface;
		choice->profile = h20capacity()->name;
		choice->package = "builtin";
		choice->capability = "read-capacity";
		choice->reason = "builtin";
		out->matched = 1;
		return inventory->count == 1;
	}
	if(strcmp(inventory->candidate, "hid.report.v1")){
		for(i = 0; i < inventory->count; i++)
			out->iface[i].reason = "no-driver";
		return 1;
	}
	if(!h9parse(&dev, id, sample->device, H6Device, sample->config, sample->length, sample->active) ||
	   dev.count != inventory->count)
		return 0;
	for(i = 0; i < dev.count; i++){
		choice = out->iface+i;
		f = dev.iface+i;
		if(!f->report){
			choice->reason = "no-report";
			continue;
		}
		pkg = h4pick(registry, &f->port.key);
		if(!pkg){
			choice->reason = "no-package";
			continue;
		}
		profile = h20profile(pkg, &f->port.key);
		if(!profile){
			choice->reason = "module-unavailable";
			continue;
		}
		choice->profile = profile->name;
		/* Names are unique in H4. Leave the approval token and IDs private. */
		choice->package = pkg->name;
		choice->source = pkg;
		choice->capability = h4cap(pkg->profile);
		choice->reason = pkg->exact ? "device-id" : "class-protocol";
		out->matched++;
	}
	return 1;
}

int
h27show(H27Device *dev, int slot, int group, int hub, int port)
{
	H27Choice *c;
	char buf[224];
	int i, n;

	for(i = 0; i < dev->inventory.count; i++){
		c = dev->iface+i;
		if(c->profile)
			n = snprint(buf, sizeof buf, "H27_MATCH slot=%d group=%d hub=%d port=%d interface=%d "
				"profile=%s package=%s capability=%s basis=%s\n",
				slot, group, hub, port, i, c->profile, c->package, c->capability, c->reason);
		else
			n = snprint(buf, sizeof buf, "H27_SKIP slot=%d group=%d hub=%d port=%d interface=%d reason=%s\n",
				slot, group, hub, port, i, c->reason);
		if(n <= 0 || n >= (int)sizeof buf || write(1, buf, n) != n)
			return 0;
	}
	return 1;
}
