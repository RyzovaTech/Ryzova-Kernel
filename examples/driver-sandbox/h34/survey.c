/* SPDX-License-Identifier: GPL-3.0-only */
/* One-shot diagnostic view. A row is a location, never a guard slot. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define snprint snprintf
#endif
#include "h34.h"

static int
sendline(char *buf, int n, int size)
{
	return n > 0 && n < size && write(1, buf, n) == n;
}

static int
report(H34Result *result, char *mode, int details)
{
	H34Port *p;
	H26Interface *f;
	int i, j, idle, busy, unknown, inspected, n;
	char *state, buf[224];

	idle = busy = unknown = inspected = 0;
	for(i = 0; i < result->shown; i++){
		p = result->rows+i;
		if(p->busy){
			state = "busy";
			busy++;
		}else if(!details){
			state = "idle";
			idle++;
		}else if(!p->readok){
			state = "unknown";
			unknown++;
		}else{
			state = "inspected";
			inspected++;
		}
		n = snprint(buf, sizeof buf, "H34_PORT hub=%d port=%d group=%d state=%s\n",
			p->hub, p->port, p->group, state);
		if(!sendline(buf, n, sizeof buf))
			return 0;
		if(!p->readok)
			continue;
		for(j = 0; j < p->device.count; j++){
			f = p->device.iface+j;
			n = snprint(buf, sizeof buf, "H34_INTERFACE hub=%d port=%d interface=%d family=%s "
				"class=%d subclass=%d protocol=%d in=%d out=%d bulk=%d interrupt=%d iso=%d\n",
				p->hub, p->port, j, h26family(f->family), f->family, f->subclass, f->protocol,
				f->in, f->out, f->bulk, f->interrupt, f->iso);
			if(!sendline(buf, n, sizeof buf))
				return 0;
		}
	}
	if(busy){
		n = snprint(buf, sizeof buf, "H34_HELP Busy ports were skipped. Check the owner before retrying.\n");
		if(!sendline(buf, n, sizeof buf))
			return 0;
	}
	if(unknown){
		n = snprint(buf, sizeof buf, "H34_HELP Unknown details may be unsupported, unreadable or changing. Retry survey HUB PORT.\n");
		if(!sendline(buf, n, sizeof buf))
			return 0;
	}
	n = snprint(buf, sizeof buf, "H34_END mode=%s ports=%d shown=%d idle=%d busy=%d inspected=%d unknown=%d auto-bind=no\n",
		mode, result->total, result->shown, idle, busy, inspected, unknown);
	return sendline(buf, n, sizeof buf);
}

int
h34survey(int argc, char **argv)
{
	static H34Result result;
	int hub, port;
	char *mode, *reason, buf[144];

	hub = port = 0;
	reason = "use survey, survey details or survey HUB PORT in the dedicated USB guest";
	if(!h8dedicated())
		goto deny;
	if(argc == 2)
		mode = "list";
	else if(argc == 3 && !strcmp(argv[2], "details"))
		mode = "details";
	else if(argc == 4 && (hub = h6address(argv[2])) && (port = h6address(argv[3])))
		mode = "port";
	else
		goto deny;
	if(!h34sample(&result, argc != 2, hub, port)){
		reason = "incomplete, unsupported or changing USB inventory";
		goto deny;
	}
	if(hub && !result.shown){
		reason = "port absent from the current USB inventory";
		goto deny;
	}
	return report(&result, mode, argc != 2);
deny:
	snprint(buf, sizeof buf, "H34_DENIED %s\n", reason);
	write(1, buf, strlen(buf));
	return 0;
}
