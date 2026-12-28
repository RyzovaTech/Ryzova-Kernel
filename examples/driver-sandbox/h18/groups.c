/* SPDX-License-Identifier: GPL-3.0-only */
/* The supervisor owns all group state. No shared mutable child memory. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#include <unistd.h>
#endif
#include "h18.h"
#ifdef H23_RUNTIME
#include "../h23/h23.h"
#endif

enum { Open, Held, Checking, Repeat, Lost, Manual };
static char *names[] = {"open", "held", "checking", "repeat", "lost", "manual"};

typedef struct Group Group;
struct Group {
	int members, pending, state;
#ifdef H21_RUNTIME
	int attempts, manual;
#endif
#ifdef H22_RUNTIME
	int replaceable;
#endif
};
static Group groups[H10Ports+1];
static int hubs[H10Ports], number[H10Ports];

#ifdef H9_NATIVE
int
h18root(int id, char *buf, int size)
{
	char path[48];
	int fd, n;

	snprint(path, sizeof path, "/dev/usb/ep%d.0/ctl", id);
	fd = open(path, OREAD|OCEXEC);
	if(fd < 0)
		return -1;
	n = read(fd, buf, size);
	if(close(fd) < 0)
		return -1;
	return n;
}
#endif

/* The ordinary kernel ctl view exposes no controller number. Require a
 * direct root and check its usbd port count. Do not infer controller
 * identity from consecutive IDs, speed, vendor strings or USB address. */
int
h18ports(char *buf)
{
	char *p, *end;
	static char prefix[] = "roothub csp 0x000009 ports ";
	int h, r, busy;

	p = strchr(buf, '\n');
	if(!p || !h9location(buf, &h, &r, &busy) || h || r || !busy)
		return 0;
	p++;
	if(strncmp(p, prefix, sizeof prefix-1))
		return 0;
	p += sizeof prefix-1;
	end = strchr(p, ' ');
	if(!end || strcmp(end, " xhci\n"))
		return 0;
	*end = 0;
	return h6address(p);
}

static int
rootport(int hub, int port)
{
	char buf[512];
	int n;

	n = h18root(hub, buf, sizeof buf);
	if(n <= 0 || n >= (int)sizeof buf || memchr(buf, 0, n))
		return 0;
	buf[n] = 0;
	return port > 0 && port <= h18ports(buf);
}

int
h18assign(int i, char *id, int hub, int port)
{
	int g, j;

	g = h6address(id);
	if(!g || g > H10Ports || !rootport(hub, port))
		return 0;
	for(j = 0; j < i; j++)
		if(hubs[j] == hub && number[j] != g)
			return 0;
	hubs[i] = hub;
	number[i] = g;
	groups[g].members |= 1<<i;
	return 1;
}

#ifdef H23_RUNTIME
int
h23groupof(int i)
{
	return number[i];
}

char*
h23state(int group)
{
	return names[groups[group].state];
}

#endif
void
h18status(int i)
{
	int g;

	g = number[i];
	h10print("GROUP slot=%d group=%d state=%s\n", i+1, g, names[groups[g].state]);
}

int
h18allow(int i)
{
	int g;

	g = number[i];
	if(groups[g].state == Open)
		return 1;
	h10print("DENIED group=%d state=%s\n", g, names[groups[g].state]);
	return 0;
}

void
h18lost(int i)
{
	Group *g;

	g = groups+number[i];
#ifdef H22_RUNTIME
	/* Loss during a hold, a barrier or another loss is terminal. */
	g->replaceable = g->state == Open ? 1<<i : 0;
#endif
#ifdef H23_RUNTIME
	h23port(i, H23Loss);
#endif
	if(g->state != Lost){
		g->state = Lost;
		h10print("GROUP lost group=%d slot=%d\n", number[i], i+1);
	}
}

int
h18notify(void)
{
	return write(0, "!", 1) == 1;
}

/* A detach arriving after review started may invalidate a member that
 * already acknowledged. Require a whole fresh review in that case. */
void
h18detach(int i)
{
	Group *g;

	g = groups+number[i];
#ifdef H23_RUNTIME
	h23port(i, H23Detach);
#endif
	if(g->state == Open || g->state == Checking){
		g->state = g->state == Open ? Held : Repeat;
		h10print("GROUP hold group=%d slot=%d\n", number[i], i+1);
	}
}

static int
begin(Group *g, int n)
{
	g->state = Checking;
	g->pending = g->members;
	h10print("RECOVERY begin group=%d\n", n);
	return g->pending;
}

#ifdef H22_RUNTIME
int
h22eligible(int i, int unavailable)
{
	Group *g;

	g = groups+number[i];
	return g->state == Lost && g->replaceable == (1<<i) && !g->pending &&
		(g->members & unavailable) == (1<<i);
}

/* Called immediately after spawning, before reading any more input.
 * Require every member to acknowledge. Preserve H21's attempt budget. */
int
h22begin(int i)
{
	Group *g;

	g = groups+number[i];
#ifdef H23_RUNTIME
	h23port(i, H23Replace);
#endif
	g->replaceable = g->manual = 0;
	return begin(g, number[i]);
}
#endif

#ifdef H21_RUNTIME
/* Bounded per group, including a second detach during the barrier.
 * An occupied member defers the review without consuming an attempt.
 * Only a completed operator-requested review replenishes the budget. */
int
h21automatic(int n, int unavailable)
{
	Group *g;

	if(n < 1 || n > H10Ports)
		return 0;
	g = groups+n;
	if(g->state != Held || g->pending)
		return 0;
	if(g->attempts >= 2){
#ifdef H23_RUNTIME
		h23group(n, H23Limit);
#endif
		g->state = Manual;
		h10print("H21_MANUAL group=%d reason=limit\n", n);
		return 0;
	}
	if(g->members & unavailable)
		return 0;
#ifdef H23_RUNTIME
	h23group(n, H23Auto);
#endif
	g->manual = 0;
	h10print("H21_AUTO group=%d attempt=%d\n", n, ++g->attempts);
	return begin(g, n);
}
#endif

/* No partial sends on failed preflight. After any send error the caller
 * marks the group lost. The other groups do not join this barrier. */
int
h18begin(char *id, int unavailable)
{
	Group *g;
	int n;

	n = h6address(id);
	if(!n || n > H10Ports || !groups[n].members){
		h10print("DENIED recovery group\n");
		return 0;
	}
	g = groups+n;
	if(g->state == Lost || g->pending || (g->members & unavailable)){
		h10print("DENIED recovery group=%d unavailable\n", n);
		return 0;
	}
#ifdef H21_RUNTIME
#ifdef H23_RUNTIME
	h23group(n, H23Operator);
#endif
	g->manual = 1;
#endif
	return begin(g, n);
}

void
h18done(int i)
{
	Group *g;

	g = groups+number[i];
	if(!(g->pending & (1<<i)) || g->state == Lost)
		return;
	g->pending &= ~(1<<i);
	if(g->pending)
		return;
	if(g->state == Repeat){
#ifdef H23_RUNTIME
		h23group(number[i], H23Repeat);
#endif
		g->state = Held;
		h10print("RECOVERY repeat group=%d\n", number[i]);
	}else{
#ifdef H21_RUNTIME
		if(g->manual)
			g->attempts = 0;
#endif
#ifdef H23_RUNTIME
		h23group(number[i], H23Complete);
#endif
		g->state = Open;
		h10print("RECOVERY complete group=%d\n", number[i]);
	}
}

int
h18finished(void)
{
	int n;

	for(n = 1; n <= H10Ports; n++)
		if(groups[n].pending || groups[n].state == Lost)
			return 0;
	return 1;
}
