/* SPDX-License-Identifier: GPL-3.0-only */
/* Private to one foreground watch. Never retain a device or registry pointer. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define snprint snprintf
#endif
#include "h30.h"
#ifdef H31_RUNTIME
#include "../h31/h31.h"
#endif
#ifdef H32_RUNTIME
#include "../h32/h32.h"
#endif

typedef struct Role Role;
typedef struct Event Event;
typedef struct Journal Journal;

struct Role {
	char *reason;
	char package[H4Name];
};
struct Event {
	int seq, hub, port, count;
	long long ms;
	char *event, *reason;
	Role before[H8Max], after[H8Max];
	int selected[H8Max];
};
struct Journal {
	Event entries[H30Depth];
	int next, retained, overwritten, seq, saturated;
	long long start, ms;
	int adjusted, hardware, samples, failures, streak, longest;
	int attached, detached, changed, compatibility, pauses, resets;
	int inventory, descriptors, registry, roots;
	int ports, candidates;
	char *paused;
};
static Journal logbook;

static void
increment(int *n)
{
	if(*n < H2MaxSerial)
		(*n)++;
	else
		logbook.saturated = 1;
}

static Event*
append(char *name, char *reason)
{
	Journal *j;
	Event *e;

	j = &logbook;
	if(j->retained == H30Depth)
		increment(&j->overwritten);
	else
		j->retained++;
	increment(&j->seq);
	e = j->entries+j->next;
	j->next = (j->next+1)%H30Depth;
	memset(e, 0, sizeof *e);
	e->seq = j->seq;
	e->ms = j->ms;
	e->event = name;
	e->reason = reason;
	return e;
}

void
h30start(int hardware, long long now)
{
	memset(&logbook, 0, sizeof logbook);
	logbook.hardware = hardware;
	logbook.start = now;
#ifdef H31_RUNTIME
	h31start();
#endif
}

/* Count every failed poll, including retries suppressed by H29. Record
 * only changes of failure reason until a complete view is available. */
void
h30sample(long long now, char *error)
{
	Journal *j;

	j = &logbook;
#ifdef H31_RUNTIME
	h31sample(now, error);
#endif
	if(now < j->start || now-j->start < j->ms)
		j->adjusted = 1;
	else
		j->ms = now-j->start;
	increment(&j->samples);
	if(!error)
		return;
	increment(&j->failures);
	increment(&j->streak);
	if(j->streak > j->longest)
		j->longest = j->streak;
	if(!strcmp(error, "inventory"))
		increment(&j->inventory);
	else if(!strcmp(error, "descriptors"))
		increment(&j->descriptors);
	else if(!strcmp(error, "registry"))
		increment(&j->registry);
	else if(!strcmp(error, "roots"))
		increment(&j->roots);
	if(!j->paused)
		increment(&j->pauses);
	else if(!strcmp(error, j->paused))
		return;
	j->paused = error;
	j->ports = j->candidates = -1;
	append("paused", error);
}

void
h30frame(int ports, int candidates, int reset)
{
	Journal *j;

	j = &logbook;
	if(reset){
#ifdef H31_RUNTIME
		h31boundary();
#ifdef H32_RUNTIME
		h32break(0, 0, "roots");
#endif
#endif
		increment(&j->resets);
		append("reset", j->paused ? "recovered" : "roots");
	}else if(!j->retained)
		append("initial", "start");
	j->ports = ports;
	j->candidates = candidates;
	j->paused = 0;
	j->streak = 0;
}

/* Only static event/reason literals outlive each observation. Package
 * names are copied before the next poll reuses either H29 frame. */
static H4Package*
capture(Role *r, H29Frame *f, int slot, int k)
{
	H27Device *dev;
	H27Choice *c;

	if(slot < 0 || k >= f->dev[slot].inventory.count)
		return 0;
	dev = f->dev+slot;
	c = dev->iface+k;
	r->reason = h28reason(dev, logbook.hardware ? 0 : &f->registry, k);
	if(c->profile)
		strcpy(r->package, c->package);
	return c->source;
}

void
h30port(char *name, H29Frame *old, int a, H29Frame *next, int b)
{
	Event *e;
	H29Location *p;
	H4Package *x, *y;
	int k;
	char *why;
#ifdef H31_RUNTIME
	int lost;

	lost = 0;
#endif

	/* A requested status includes unchanged ports. Keep them out of
	 * history unless they establish a new baseline. */
	if(old && !strcmp(name, "present"))
		return;
	p = a >= 0 ? old->loc+a : next->loc+b;
	why = "baseline";
	if(a < 0 && old){
		increment(&logbook.attached);
		why = "occupied";
	}else if(b < 0){
		increment(&logbook.detached);
		why = "vacant";
	}else if(a >= 0){
		if(!strcmp(name, "compatibility")){
			increment(&logbook.compatibility);
			why = "driver";
		}else{
			increment(&logbook.changed);
			if(p->physical != next->loc[b].physical)
				why = "mapping";
			else if(p->address != next->loc[b].address || old->dev[a].probe.id != next->dev[b].probe.id)
				why = "address";
			else
				why = "descriptors";
		}
	}
	e = append(name, why);
	e->hub = p->hub;
	e->port = p->port;
	if(a >= 0)
		e->count = old->dev[a].inventory.count;
	if(b >= 0 && next->dev[b].inventory.count > e->count)
		e->count = next->dev[b].inventory.count;
	for(k = 0; k < e->count; k++){
		x = capture(e->before+k, old, a, k);
		y = capture(e->after+k, next, b, k);
		/* Report a changed approval even for a same-name upgrade.
		 * Never store or print the token. */
		e->selected[k] = (!x != !y) || (x && y && strcmp(x->token, y->token));
#ifdef H31_RUNTIME
		if(e->after[k].reason && !strcmp(e->after[k].reason, "module-unavailable") &&
		   e->before[k].reason && strcmp(e->before[k].reason, "module-unavailable"))
			lost = 1;
#endif
	}
#ifdef H31_RUNTIME
	h31port(e->hub, e->port, name, lost);
#endif
}

static int
emit(char *line, int n, int limit)
{
	return n > 0 && n < limit && write(1, line, n) == n;
}

static int
endquery(char *name, int shown)
{
	Journal *j;
	char line[192];
	int n;

	j = &logbook;
	n = snprint(line, sizeof line, "H30_END query=%s shown=%d retained=%d overwritten=%d saturated=%d clock_adjusted=%d\n",
		name, shown, j->retained, j->overwritten, j->saturated, j->adjusted);
	return emit(line, n, sizeof line);
}

static int
history(int hub, int port)
{
	Journal *j;
	Event *e;
	Role *a, *b;
	char line[256];
	int i, k, n, shown;

	j = &logbook;
	shown = 0;
	for(i = 0; i < j->retained; i++){
		e = j->entries+(j->next+H30Depth-j->retained+i)%H30Depth;
		/* Global boundaries also apply to every filtered port. */
		if(hub && e->hub && (hub != e->hub || port != e->port))
			continue;
		shown++;
		n = snprint(line, sizeof line, "H30_EVENT seq=%d ms=%lld event=%s hub=%d port=%d reason=%s\n",
			e->seq, e->ms, e->event, e->hub, e->port, e->reason);
		if(!emit(line, n, sizeof line))
			return 0;
		for(k = 0; k < e->count; k++){
			a = e->before+k;
			b = e->after+k;
			n = snprint(line, sizeof line, "H30_IF seq=%d interface=%d before=%s previous=%s "
				"after=%s package=%s selection_changed=%d\n", e->seq, k,
				a->reason ? a->reason : "-", a->package[0] ? a->package : "-",
				b->reason ? b->reason : "-", b->package[0] ? b->package : "-", e->selected[k]);
			if(!emit(line, n, sizeof line))
				return 0;
		}
	}
	return endquery("history", shown);
}

static int
health(void)
{
	Journal *j;
	char line[320];
	int n;

	j = &logbook;
	n = snprint(line, sizeof line, "H30_HEALTH state=%s ports=%d candidates=%d samples=%d attached=%d "
		"detached=%d changed=%d compatibility=%d pauses=%d resets=%d\n",
		j->paused ? "paused" : "ready", j->ports, j->candidates, j->samples, j->attached,
		j->detached, j->changed, j->compatibility, j->pauses, j->resets);
	if(!emit(line, n, sizeof line))
		return 0;
	n = snprint(line, sizeof line, "H30_ERRORS current=%s failures=%d streak=%d longest=%d "
		"inventory=%d roots=%d descriptors=%d registry=%d\n",
		j->paused ? j->paused : "-", j->failures, j->streak, j->longest,
		j->inventory, j->roots, j->descriptors, j->registry);
	return emit(line, n, sizeof line) && endquery("health", 2);
}

/* Consume a complete bounded line. No command invokes discovery or a worker. */
int
h30query(char *line)
{
	char *p;
	int hub, port;

#ifdef H31_RUNTIME
#ifdef H32_RUNTIME
	if(!strncmp(line, "follow", 6))
		return h32query(line);
#endif
	if(!strncmp(line, "alerts", 6))
		return h31query(line);
#endif
	if(!strcmp(line, "health"))
		return health();
	if(!strcmp(line, "history"))
		return history(0, 0);
	if(!strncmp(line, "history ", 8) && (p = strchr(line+8, ' ')) != 0){
		*p++ = 0;
		hub = h6address(line+8);
		port = h6address(p);
		if(hub && port)
			return history(hub, port);
	}
	return -1;
}
