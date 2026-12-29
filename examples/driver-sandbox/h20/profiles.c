/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#endif
#include "h20.h"
#include "../h17/h17.h"

static H20Profile pointer = {"pointer.v1", "pointer", "0102010101"};
static H20Profile keyboard = {"keyboard.v1", "private", "010104020d0c"};
static H20Profile capacity = {"capacity.v1", "builtin", "lun0"};

H20Profile*
h20capacity(void)
{
	return &capacity;
}

/* Both the guard and the advisory matcher require the same installed
 * module, approval bytes and interface protocol. This grants no access. */
H20Profile*
h20profile(H4Package *pkg, Rzdevkey *key)
{
	H5Program program;
	H20Profile *profile;
	char *path;

	if(!pkg || (unsigned)pkg->profile != key->protocol)
		return 0;
	if(pkg->profile == Pointer)
		profile = &pointer;
	else if(pkg->profile == Keyboard)
		profile = &keyboard;
	else
		return 0;
	path = h16module(profile->module);
	if(!path || !h5load(&program, path, profile->approval) || !h5valid(&program, key->protocol))
		return 0;
	return profile;
}

/* Use the same descriptor bytes as H11 and the report bindings from H16.
 * This only lists candidates. The isolated H7 parser still has to accept
 * the layout at run time, before the broker opens an interrupt endpoint. */
int
h20identify(H20Set *set, H11Probe *p, H11Match *m, H8Review *review)
{
	H8Device dev;
	H8Interface *f;
	H4Package *pkg;
	H20Profile *profile;
	int i;

	memset(set, 0, sizeof *set);
	if(m->driver->probe == h11storage){
		set->profile[0] = h20capacity();
		return 1;
	}
	if(!h9parse(&dev, p->id, p->device, H6Device, p->config, p->length, p->active) ||
	   strcmp(dev.token, m->token) || strcmp(dev.token, review->device))
		return 0;
	for(i = 0; i < dev.count; i++){
		f = dev.iface+i;
		if(!f->report || !review->binding[i][0])
			continue;
		pkg = h20pick(&f->port.key);
		profile = h20profile(pkg, &f->port.key);
		if(!profile)
			continue;
		set->profile[i] = profile;
		set->package[i] = pkg;
	}
	return 1;
}

int
h20show(H20Set *set, int slot, H16Request *grant)
{
	H20Profile *p;
	int i, found;

	found = 0;
	for(i = 0; i < H8Max; i++){
		p = set->profile[i];
		if(!p || (grant && grant->iface != i))
			continue;
		if(h17print("%s slot=%d profile=%s interface=%d package=%s module=%s approval=%s\n",
		   grant ? "H20_GRANT" : "H20_CAP", slot, p->name, i,
		   set->package[i] ? set->package[i]->token : "builtin",
		   p->module, p->approval) <= 0)
			return 0;
		found++;
	}
	return found || (!grant && h17print("H20_NONE slot=%d\n", slot) > 0);
}

/* Never choose between duplicate roles. No package, path, opcode or
 * transport argument comes from the command. Keep H16's grant checks. */
int
h20prepare(H20Set *set, H16Driver *driver, H8Review *review, H16Request *request,
	int n, char **args)
{
	H20Profile *p;
	char iface[2], *params[4];
	int i, id;

	if(n != 1 && n != 2)
		return 0;
	id = -1;
	for(i = 0; i < H8Max; i++){
		p = set->profile[i];
		if(!p || strcmp(args[0], p->name))
			continue;
		if(n == 2 && (args[1][0] != '0'+i || args[1][1]))
			continue;
		if(id >= 0)
			return 0;
		id = i;
	}
	if(id < 0)
		return 0;
	p = set->profile[id];
	if(p == &capacity)
		return driver->prepare(review, request, 0, 0);
	iface[0] = '0'+id;
	iface[1] = 0;
	params[0] = iface;
	params[1] = set->package[id]->token;
	params[2] = p->module;
	params[3] = p->approval;
	return driver->prepare(review, request, 4, params);
}
