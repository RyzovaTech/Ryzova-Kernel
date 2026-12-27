/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#define sizefmt "block=%ud bytes=%llud"
#else
#include <stdio.h>
#include <string.h>
#define print printf
#define USED(x) ((void)(x))
#define sizefmt "block=%u bytes=%llu"
#endif
#include "h16.h"
#ifdef H17_RUNTIME
#include "../h17/h17.h"
#undef print
#define print h17print
#endif

static int
diskreview(H11Match *match, H8Review *review)
{
	USED(review);
	return match->driver->probe == h11storage;
}

static int
diskprepare(H8Review *review, H16Request *request, int count, char **args)
{
	USED(review);
	USED(request);
	USED(args);
	return count == 0;
}

static int
measure(H11Match *match, H8Review *review, H16Request *request, H16Result *result)
{
	USED(review);
	USED(request);
	return h11measure(match, &result->size);
}

static int
sizeoutput(int slot, H16Request *request, H16Result *r)
{
	USED(request);
	return print("H16_SIZE slot=%d " sizefmt "\n", slot, r->size.block, r->size.bytes) > 0;
}

static int
sample(H8Review *review, H16Request *r, H2Event *event)
{
	char *args[4];

	args[0] = review->binding[r->iface];
	args[1] = r->package;
	args[2] = r->path;
	args[3] = r->approval;
	return h16sample(review, args, event);
}

char*
h16module(char *name)
{
#ifdef H20_RUNTIME
	if(!strcmp(name, "pointer"))
		return "../h20/pointer.rzmod";
#endif
	if(!strcmp(name, "rotate"))
		return "../h5/modules/rotate.rzmod";
	if(!strcmp(name, "private"))
		return "../h5/modules/private.rzmod";
	if(!strcmp(name, "presence"))
		return "../h6/presence.rzmod";
	return 0;
}

static int
hidprepare(H8Review *review, H16Request *r, int count, char **args)
{
	int id;

	if(count != 4 || !args[0][0] || args[0][1])
		return 0;
	id = args[0][0]-'0';
	if(id < 0 || id >= H8Max || !review->binding[id][0] ||
	   strlen(args[1]) >= H4Token ||
	   strlen(args[3]) >= H5Token)
		return 0;
	r->iface = id;
	strcpy(r->package, args[1]);
	r->path = h16module(args[2]);
	if(!r->path)
		return 0;
	strcpy(r->approval, args[3]);
	return sample(review, r, 0);
}

static int
hidexecute(H11Match *match, H8Review *review, H16Request *request, H16Result *result)
{
	USED(match);
	return sample(review, request, &result->event);
}

static int
eventoutput(int slot, H16Request *request, H16Result *result)
{
	H2Event *e;

	e = &result->event;
	if(e->profile == Pointer)
		return print("H16_POINTER slot=%d interface=%d buttons=%d dx=%d dy=%d\n",
			slot, request->iface, e->a, e->b, e->c) > 0;
	return e->profile == Keyboard &&
		print("H16_KEYBOARD slot=%d interface=%d keys=%d modifiers=%d released=yes\n",
			slot, request->iface, e->a, e->b) > 0;
}

static H16Driver drivers[] = {
	{"storage.capacity.v1", "size", diskreview, diskprepare, measure, sizeoutput},
	{"hid.report.v1", "sample", h16inspect, hidprepare, hidexecute, eventoutput},
};

/* A new H11 match grants nothing until a reviewed adapter is present. */
H16Driver*
h16driver(H11Match *match)
{
	H16Driver *found;
	unsigned i;

	found = 0;
	for(i = 0; i < sizeof drivers/sizeof drivers[0]; i++)
		if(!strcmp(drivers[i].name, match->driver->name)){
			if(found)
				return 0;
			found = drivers+i;
		}
	return found;
}
