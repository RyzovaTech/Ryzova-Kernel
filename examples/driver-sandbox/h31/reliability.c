/* SPDX-License-Identifier: GPL-3.0-only */
/* Count observed transitions. Coordinates do not establish device identity. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define snprint snprintf
#endif
#include "h31.h"
#ifdef H33_RUNTIME
#include "../h33/h33.h"
#endif
#ifdef H32_RUNTIME
#include "../h32/h32.h"
#endif

enum { Removed, Changed, Driver, Nportkinds };
typedef struct Window Window;
typedef struct Track Track;
typedef struct Monitor Monitor;
struct Window {
	long long at[H31Threshold];
	int count, pending;
};
struct Track {
	int hub, port;
	Window issue[Nportkinds];
};
struct Monitor {
	long long now;
	Track tracks[H31Tracks];
	Window failure;
	char *reason;
	int issued, skipped, adjusted, saturated, limit;
};
static Monitor monitor;
static char *names[Nportkinds] = {"disconnects", "changes", "driver"};

static void
increment(int *n)
{
	if(*n < H2MaxSerial)
		(*n)++;
	else
		monitor.saturated = 1;
}

void
h31start(void)
{
	memset(&monitor, 0, sizeof monitor);
#ifdef H32_RUNTIME
	h32start();
#endif
}

void
h31boundary(void)
{
	memset(monitor.tracks, 0, sizeof monitor.tracks);
}

static void
shift(Window *w)
{
	int i;

	for(i = 1; i < w->count; i++)
		w->at[i-1] = w->at[i];
	w->count--;
}

static void
expire(Window *w)
{
	while(w->count && monitor.now-w->at[0] >= H31Window)
		shift(w);
}

static void
hit(Window *w)
{
	/* The latest three timestamps suffice for both threshold crossing
	 * and expiry. Continuing activity must not keep printing a warning. */
	if(w->count == H31Threshold)
		shift(w);
	else if(w->count == H31Threshold-1)
		w->pending = 1;
	w->at[w->count++] = monitor.now;
}

static int
empty(Track *t)
{
	int k;

	for(k = 0; k < Nportkinds; k++)
		if(t->issue[k].count)
			return 0;
	return 1;
}

void
h31sample(long long now, char *error)
{
	Track *t;
	int i, k;

#ifdef H32_RUNTIME
	h32sample(now, error);
#endif
	if(now < 0 || now < monitor.now){
		h31boundary();
		monitor.reason = 0;
		increment(&monitor.adjusted);
	}
	monitor.now = now;
	if(!error || !monitor.reason || strcmp(monitor.reason, error))
		memset(&monitor.failure, 0, sizeof monitor.failure);
	monitor.reason = error;
	if(error){
		/* No per-port attribution is possible for a discarded frame. */
		h31boundary();
		expire(&monitor.failure);
		hit(&monitor.failure);
		return;
	}
	for(i = 0; i < H31Tracks; i++){
		t = monitor.tracks+i;
		if(!t->hub)
			continue;
		for(k = 0; k < Nportkinds; k++)
			expire(t->issue+k);
		if(empty(t))
			t->hub = 0;
	}
}

void
h31port(int hub, int port, char *event, int lost)
{
	Track *t, *vacant;
	int kind;

	if(!strcmp(event, "detached"))
		kind = Removed;
	else if(!strcmp(event, "changed"))
		kind = Changed;
	else if(lost && !strcmp(event, "compatibility"))
		kind = Driver;
	else
		return;
#ifdef H32_RUNTIME
	if(kind != Driver)
		h32break(hub, port, event);
#endif
	vacant = 0;
	for(t = monitor.tracks; t < monitor.tracks+H31Tracks; t++){
		if(t->hub == hub && t->port == port)
			break;
		if(!t->hub && !vacant)
			vacant = t;
	}
	if(t == monitor.tracks+H31Tracks){
		/* Preserve already tracked ports, including pending warnings. */
		if(!vacant){
			if(!monitor.skipped)
				monitor.limit = 1;
			increment(&monitor.skipped);
			return;
		}
		t = vacant;
		memset(t, 0, sizeof *t);
		t->hub = hub;
		t->port = port;
	}
	/* Module losses belong to one uninterrupted attachment. A
	 * descriptor or address change can mean a different peripheral. */
	if(kind != Driver)
		memset(t->issue+Driver, 0, sizeof(Window));
	if(kind == Removed)
		memset(t->issue+Changed, 0, sizeof(Window));
	hit(t->issue+kind);
}

static char*
advice(char *name)
{
	if(!strcmp(name, "disconnects"))
		return "Devices keep leaving this port. If unexpected, check the connector and power.";
	if(!strcmp(name, "changes"))
		return "USB details keep changing. Check the connection and review this port's history.";
	if(!strcmp(name, "driver"))
		return "A driver module keeps becoming unavailable. Check the module and its approval.";
	if(!strcmp(name, "registry"))
		return "Package checks keep failing. Check the registry and other sessions using it.";
	if(!strcmp(name, "roots"))
		return "USB controllers are missing from the scan. Check the USB service and namespace.";
	if(!strcmp(name, "descriptors"))
		return "USB details cannot be read consistently. Check connections and try one device at a time.";
	return "The USB inventory is unstable or busy. Check connections and other USB sessions.";
}

static int
report(Window *w, int hub, int port, char *name, int query)
{
	char buf[320];
	int n;

	n = snprint(buf, sizeof buf, "H31_%s type=%s hub=%d port=%d span_ms=%lld\nH31_HELP %s\n",
		query ? "ACTIVE" : "ALERT", name, hub, port, w->at[H31Threshold-1]-w->at[0], advice(name));
	if(n <= 0 || n >= (int)sizeof buf || write(1, buf, n) != n)
		return 0;
	if(!query){
		w->pending = 0;
		increment(&monitor.issued);
	}
	return 1;
}

static int
show(int query, int hub, int port)
{
	Track *t;
	Window *w;
	char buf[224];
	int i, k, n, shown;

	shown = 0;
	w = &monitor.failure;
#ifdef H32_RUNTIME
	if(!query && w->count == H31Threshold && !h32mark(monitor.reason, 0, 0, w->pending))
		return 0;
#endif
	if(query ? w->count == H31Threshold : w->pending){
		if(!report(w, 0, 0, monitor.reason, query))
			return 0;
		shown++;
	}
	for(i = 0; i < H31Tracks; i++){
		t = monitor.tracks+i;
		if(!t->hub || (hub && (hub != t->hub || port != t->port)))
			continue;
		for(k = 0; k < Nportkinds; k++){
			w = t->issue+k;
#ifdef H32_RUNTIME
			if(!query && w->count == H31Threshold && !h32mark(names[k], t->hub, t->port, w->pending))
				return 0;
#endif
			if(query ? w->count != H31Threshold : !w->pending)
				continue;
			if(!report(w, t->hub, t->port, names[k], query))
				return 0;
			shown++;
		}
	}
	if(!query)
		return 1;
	n = snprint(buf, sizeof buf, "H31_END query=alerts active=%d issued=%d skipped=%d "
		"clock_resets=%d saturated=%d threshold=%d window_ms=%d\n",
		shown, monitor.issued, monitor.skipped, monitor.adjusted, monitor.saturated, H31Threshold, H31Window);
	return n > 0 && n < (int)sizeof buf && write(1, buf, n) == n;
}

/* Emit only after the complete live frame or pause notice. */
int
h31flush(void)
{
	static char warning[] = "H31_LIMIT Port tracking is full. Check the skipped count with alerts.\n";

	if(monitor.limit){
		if(write(1, warning, sizeof warning-1) != sizeof warning-1)
			return 0;
		monitor.limit = 0;
	}
	return show(0, 0, 0);
}

int
h31query(char *line)
{
	char *p;
	int hub, port;

	if(!strcmp(line, "alerts"))
		return show(1, 0, 0);
	if(!strncmp(line, "alerts ", 7) && (p = strchr(line+7, ' ')) != 0){
		*p++ = 0;
		hub = h6address(line+7);
		port = h6address(p);
		if(hub && port)
			return show(1, hub, port);
	}
	return -1;
}

#ifdef H33_RUNTIME
int
h31skipped(void)
{
	return monitor.skipped;
}
#endif
