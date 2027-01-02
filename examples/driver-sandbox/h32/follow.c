/* SPDX-License-Identifier: GPL-3.0-only */
/* Follow H31's live windows using only completed H29 snapshots. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define snprint snprintf
#endif
#include "h32.h"
#ifdef H33_RUNTIME
#include "../h33/h33.h"
#endif

enum {
	MaxLive = H31Tracks*3+1,
	Keep = 16,
	SteadyMs = 5000,
	MinSamples = 3,
	MaxGap = 3000,
};

typedef struct Case Case;
typedef struct View View;
struct Case {
	char *kind, *state, *ended;
	int hub, port;
	int roles, samples;
	long long since;
};
struct View {
	Case items[MaxLive];
	int count;
};

/* Only static labels and numbers survive a frame. No registry, descriptor,
 * approval or worker references are retained. */
static View views[2], *live, *nextview;
static Case recent[Keep];
static int first, kept, overwritten, saturated;
static long long now, previous;
static char *failure;

void
h32start(void)
{
	live = views;
	nextview = views+1;
	live->count = nextview->count = 0;
	first = kept = overwritten = saturated = 0;
	now = previous = 0;
	failure = 0;
}

void
h32sample(long long ms, char *error)
{
	Case *c;

	previous = now;
	now = ms;
	failure = error;
	nextview->count = 0;
	for(c = live->items; c < live->items+live->count; c++){
		if(ms < 0 || ms < previous)
			c->ended = "clock";
		else if(c->hub && error)
			c->ended = "scan-gap";
		else if(!c->hub && !error)
			c->ended = "scan-ok";
		else if(!c->hub && strcmp(c->kind, error))
			c->ended = "cause-changed";
	}
}

/* A detail change restarts the stability measurement on this port.
 * Driver evidence cannot follow a replacement attachment. */
void
h32break(int hub, int port, char *event)
{
	Case *c;

	for(c = live->items; c < live->items+live->count; c++){
		if(c->ended || !c->hub)
			continue;
		if(!hub){
			c->ended = "roots";
			continue;
		}
		if(c->hub != hub || c->port != port)
			continue;
		c->samples = 0;
		if(!strcmp(c->kind, "driver") ||
		   (!strcmp(c->kind, "changes") && !strcmp(event, "detached")))
			c->ended = event;
	}
}

/* A window can expire and cross the threshold again in the same poll.
 * H31's pending bit distinguishes that case from continued activity. */
int
h32mark(char *kind, int hub, int port, int fresh)
{
	Case *c, *n;

	if(nextview->count >= MaxLive)
		return 0;
	n = nextview->items+nextview->count++;
	memset(n, 0, sizeof *n);
	n->kind = kind;
	n->hub = hub;
	n->port = port;
	if(!fresh)
		for(c = live->items; c < live->items+live->count; c++)
			if(c->kind && !c->ended && c->hub == hub && c->port == port && !strcmp(c->kind, kind)){
				*n = *c;
				c->kind = 0;
				break;
			}
	return 1;
}

static char*
observe(Case *c, H29Frame *f)
{
	H27Device *d;
	int i, missing, candidates;

	if(!c->hub)
		return "retrying";
	for(i = 0; i < f->count; i++)
		if(f->loc[i].hub == c->hub && f->loc[i].port == c->port)
			break;
	if(i == f->count){
		c->samples = 0;
		return "vacant";
	}
	if(!strcmp(c->kind, "driver")){
		d = f->dev+i;
		missing = candidates = 0;
		for(i = 0; i < d->inventory.count; i++){
			if(!strcmp(h28reason(d, &f->registry, i), "module-unavailable"))
				missing |= 1<<i;
			if(d->iface[i].profile)
				candidates |= 1<<i;
		}
		/* A working sibling or a removed package cannot demonstrate
		 * that the affected interfaces have candidates again. */
		c->roles |= missing;
		if(missing)
			return "missing";
		if(!c->roles || (candidates & c->roles) != c->roles)
			return "unmatched";
		return "candidate";
	}
	if(!c->samples || now-previous > MaxGap){
		c->since = now;
		c->samples = 1;
	}else if(c->samples < MinSamples)
		c->samples++;
	if(c->samples >= MinSamples && now-c->since >= SteadyMs)
		return "steady";
	return "settling";
}

static char*
hint(char *state)
{
	if(!strcmp(state, "retrying"))
		return "Checks are still failing. The monitor will retry.";
	if(!strcmp(state, "vacant"))
		return "The port is empty. Check the connection if a device is expected.";
	if(!strcmp(state, "settling"))
		return "A device is present. Waiting for consistent readings.";
	if(!strcmp(state, "steady"))
		return "USB details have remained consistent for at least five seconds.";
	if(!strcmp(state, "missing"))
		return "A required module is still unavailable.";
	if(!strcmp(state, "unmatched"))
		return "An affected interface still lacks a candidate. Check installed packages.";
	return "Affected interfaces have candidates again. Review them before granting access.";
}

static int
emit(Case *c, char *tag)
{
	char buf[288], *help;
	int n;

	help = hint(c->state);
	if(c->ended){
		if(!strcmp(c->ended, "scan-ok"))
			help = "A complete scan succeeded again.";
		else if(!strcmp(c->ended, "expired"))
			help = "The warning window elapsed. Use status for a fresh check.";
		else
			help = "The earlier observations no longer apply. Check the latest status.";
		n = snprint(buf, sizeof buf, "H32_%s type=%s hub=%d port=%d last=%s reason=%s\nH32_HELP %s\n",
			tag, c->kind, c->hub, c->port, c->state, c->ended, help);
	}else
		n = snprint(buf, sizeof buf, "H32_%s type=%s hub=%d port=%d state=%s\nH32_HELP %s\n",
			tag, c->kind, c->hub, c->port, c->state, help);
	return n > 0 && n < (int)sizeof buf && write(1, buf, n) == n;
}

int
h32flush(H29Frame *frame)
{
	Case *c;
	View *tmp;
	char *state;

	if((frame == 0) != (failure != 0))
		return 0;
	for(c = live->items; c < live->items+live->count; c++){
		if(!c->kind)
			continue;
		if(!c->ended)
			c->ended = "expired";
		if(!emit(c, "CLOSE"))
			return 0;
		if(kept == Keep){
			first = (first+1)%Keep;
			kept--;
			if(overwritten < H2MaxSerial)
				overwritten++;
			else
				saturated = 1;
		}
		recent[(first+kept++)%Keep] = *c;
	}
	for(c = nextview->items; c < nextview->items+nextview->count; c++){
		if(c->hub && !frame)
			return 0;
		state = observe(c, frame);
		if(c->state && !strcmp(state, c->state))
			continue;
		c->state = state;
		if(!emit(c, "UPDATE"))
			return 0;
	}
	tmp = live;
	live = nextview;
	nextview = tmp;
	return 1;
}

int
h32query(char *line)
{
	Case *c;
	char *p, buf[144];
	int hub, port, i, n, active, closed;

	hub = port = 0;
	if(strcmp(line, "follow")){
		if(strncmp(line, "follow ", 7) || !(p = strchr(line+7, ' ')))
			return -1;
		*p++ = 0;
		hub = h6address(line+7);
		port = h6address(p);
		if(!hub || !port)
			return -1;
	}
	active = closed = 0;
	for(i = 0; i < live->count+kept; i++){
		c = i < live->count ? live->items+i : recent+(first+i-live->count)%Keep;
		if(hub && c->hub && (hub != c->hub || port != c->port))
			continue;
		if(!emit(c, c->ended ? "PAST" : "CURRENT"))
			return 0;
		if(c->ended)
			closed++;
		else
			active++;
	}
	n = snprint(buf, sizeof buf, "H32_END query=follow active=%d closed=%d retained=%d overwritten=%d saturated=%d\n",
		active, closed, kept, overwritten, saturated);
	return n > 0 && n < (int)sizeof buf && write(1, buf, n) == n;
}

#ifdef H33_RUNTIME
/* Borrow only live coordinates and static labels until the next poll. */
char*
h32current(int index, int *hub, int *port, char **state)
{
	Case *c;

	if(index < 0 || index >= live->count)
		return 0;
	c = live->items+index;
	*hub = c->hub;
	*port = c->port;
	*state = c->state;
	return c->kind;
}
#endif
