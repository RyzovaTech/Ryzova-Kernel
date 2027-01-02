/* SPDX-License-Identifier: GPL-3.0-only */
/* Use completed observations only. No device access or command dispatch. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define snprint snprintf
#endif
#include "h33.h"

typedef struct Target Target;
struct Target {
	int hub, port, group;
	int disconnects, changes;
	char *driver, *link;
};

/* At most 32 tracked coordinates plus four occupied ports with a
 * current module failure. Rebuild on every query, including filters. */
static Target targets[H31Tracks+H10Ports];
static int count;

int
h33coords(char *s, int *hub, int *port)
{
	char *p;

	if(*s != ' ' || !(p = strchr(s+1, ' ')))
		return 0;
	*p++ = 0;
	*hub = h6address(s+1);
	*port = h6address(p);
	return *hub && *port;
}

static Target*
target(int hub, int port)
{
	Target *t;

	for(t = targets; t < targets+count; t++)
		if(t->hub == hub && t->port == port)
			return t;
	if(count >= H31Tracks+H10Ports)
		return 0;
	count++;
	memset(t, 0, sizeof *t);
	t->hub = hub;
	t->port = port;
	return t;
}

static int
collect(H29Frame *f, int hardware)
{
	int i, j, h, p;
	char *kind, *state;
	Target *t;
	H27Device *d;

	for(i = 0; (kind = h32current(i, &h, &p, &state)) != 0; i++){
		if(!h || !(t = target(h, p)))
			return 0;
		if(!strcmp(kind, "driver"))
			t->driver = state;
		else{
			if(!strcmp(kind, "disconnects"))
				t->disconnects = 1;
			else
				t->changes = 1;
			t->link = state;
		}
	}
	/* A present module failure deserves guidance even before it recurs.
	 * An unsupported device or absent package alone does not. */
	if(!hardware)
		for(i = 0; i < f->count; i++){
			d = f->dev+i;
			for(j = 0; j < d->inventory.count; j++)
				if(!strcmp(h28reason(d, &f->registry, j), "module-unavailable")){
					t = target(f->loc[i].hub, f->loc[i].port);
					if(!t)
						return 0;
					t->driver = "missing";
					break;
				}
		}
	for(i = 0; i < f->count; i++)
		for(t = targets; t < targets+count; t++)
			if(t->hub == f->loc[i].hub && t->port == f->loc[i].port)
				t->group = f->groups[i];
	return 1;
}

static int
sendline(char *buf, int n, int size)
{
	return n > 0 && n < size && write(1, buf, n) == n;
}

static char*
action(Target *t)
{
	if(!t->group)
		return "vacant";
	if(t->link && !strcmp(t->link, "settling"))
		return "wait";
	if(t->driver){
		if(!strcmp(t->driver, "missing"))
			return "module";
		if(!strcmp(t->driver, "unmatched"))
			return "package";
		return "review";
	}
	return "observe";
}

static char*
step(char *what)
{
	if(!strcmp(what, "vacant"))
		return "No device is visible here. Check this connection only if a device is expected.";
	if(!strcmp(what, "wait"))
		return "Wait for consistent USB details. Recheck this port before reviewing any driver.";
	if(!strcmp(what, "module"))
		return "Check the required module and approved profile for this port. Leave other drivers running.";
	if(!strcmp(what, "package"))
		return "Check the package for the affected interface. A different interface may still have a candidate.";
	if(!strcmp(what, "review"))
		return "Candidates are visible again. Review the attachment and each affected interface before use.";
	return "USB details now look steady. Keep watching for further changes.";
}

static int
describe(Target *t, H29Frame *f)
{
	Target *u;
	int i, peers, others, n;
	char *what, buf[352];

	peers = others = 0;
	if(t->group){
		for(i = 0; i < f->count; i++)
			if(f->groups[i] == t->group && (f->loc[i].hub != t->hub || f->loc[i].port != t->port))
				peers++;
		for(u = targets; u < targets+count; u++)
			if(u != t && u->group == t->group)
				others++;
	}
	what = action(t);
	n = snprint(buf, sizeof buf, "H33_PORT hub=%d port=%d group=%d peers=%d flagged_peers=%d "
		"disconnects=%d changes=%d link=%s driver=%s next=%s\nH33_HELP %s\n",
		t->hub, t->port, t->group, peers, others, t->disconnects, t->changes,
		t->link ? t->link : "-", t->driver ? t->driver : "-", what, step(what));
	if(!sendline(buf, n, sizeof buf))
		return 0;
	if(others){
		n = snprint(buf, sizeof buf, "H33_HELP Other ports in this recovery group also need review. Check shared connections before blaming one device.\n");
		if(!sendline(buf, n, sizeof buf))
			return 0;
	}
	if(!t->group || !strcmp(what, "review") || !strcmp(what, "observe"))
		return 1;
	n = snprint(buf, sizeof buf, "H33_HELP For a hold, quit watch and verify hub %d port %d in the new guard plan. "
		"Only then enter hold %d %d in guard.\n", t->hub, t->port, t->hub, t->port);
	return sendline(buf, n, sizeof buf);
}

static char*
pausehelp(char *reason)
{
	if(!strcmp(reason, "registry"))
		return "Check the package registry and competing sessions. Retry status when checks can finish.";
	if(!strcmp(reason, "roots"))
		return "Check the USB service and controller namespace. Retry status before selecting a port.";
	if(!strcmp(reason, "descriptors"))
		return "USB details were inconsistent. Retry status before selecting a port.";
	return "The port inventory was incomplete. Retry status before selecting a port.";
}

int
h33guide(char *line, H29Frame *f, char *error, int hardware)
{
	Target *t;
	char buf[224];
	int h, p, shown, n, skipped;

	h = p = 0;
	if(strcmp(line, "guide") && (strncmp(line, "guide ", 6) || !h33coords(line+5, &h, &p)))
		return -1;
	count = shown = 0;
	skipped = h31skipped();
	if(error){
		n = snprint(buf, sizeof buf, "H33_PAUSED reason=%s\nH33_HELP %s\n", error, pausehelp(error));
		if(!sendline(buf, n, sizeof buf))
			return 0;
	}else{
		if(!f || !collect(f, hardware))
			return 0;
		for(t = targets; t < targets+count; t++){
			if(h && (h != t->hub || p != t->port))
				continue;
			if(!describe(t, f))
				return 0;
			shown++;
		}
		if(!shown){
			n = snprint(buf, sizeof buf, "H33_HELP No current warning or observed module failure for this selection. Use status for a fresh scan.\n");
			if(!sendline(buf, n, sizeof buf))
				return 0;
		}
	}
	if(skipped){
		n = snprint(buf, sizeof buf, "H33_HELP Tracking missed transitions. Review history and request a fresh status.\n");
		if(!sendline(buf, n, sizeof buf))
			return 0;
	}
	n = snprint(buf, sizeof buf, "H33_END query=guide shown=%d total=%d paused=%d skipped=%d hardware=%d\n",
		shown, count, error != 0, skipped, hardware);
	return sendline(buf, n, sizeof buf);
}
