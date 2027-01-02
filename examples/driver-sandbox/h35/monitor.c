/* SPDX-License-Identifier: GPL-3.0-only */
/* Foreground control-file monitor. No descriptor, registry or driver access. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define snprint snprintf
#endif
#include "h35.h"

enum { PollMs = 1000, GapMs = 3000 };

typedef struct Session Session;
struct Session {
	H35Frame frame[2];
	H35Frame *last;
	long long stamp;
	int paused;
};

static long long
millis(void)
{
#ifdef H9_NATIVE
	long long t;

	t = nsec();
	return t < 0 ? -1 : t/1000000;
#else
	struct timespec t;

	if(clock_gettime(CLOCK_MONOTONIC, &t) != 0)
		return -1;
	return t.tv_sec*1000LL + t.tv_nsec/1000000;
#endif
}

static int
say(char *s)
{
	int n;

	n = strlen(s);
	return write(1, s, n) == n;
}

static H35Port*
locate(H35Frame *f, H35Port *p)
{
	int i;

	if(f)
		for(i = 0; i < f->count; i++)
			if(f->row[i].hub == p->hub && f->row[i].port == p->port)
				return f->row+i;
	return 0;
}

static char*
event(H35Frame *old, H35Port *p, int status)
{
	H35Port *before;

	if(!old)
		return "present";
	before = locate(old, p);
	if(!before)
		return "attached";
	if(before->id != p->id || before->physical != p->physical || before->address != p->address)
		return "changed";
	if(before->busy != p->busy)
		return p->busy ? "busy" : "idle";
	return status ? "present" : 0;
}

static int
row(H35Port *p, char *name, char *state)
{
	char buf[112];
	int n;

	n = snprint(buf, sizeof buf, "H35_PORT event=%s hub=%d port=%d state=%s\n",
		name, p->hub, p->port, state);
	return n > 0 && n < (int)sizeof buf && write(1, buf, n) == n;
}

/* Emit removals first. Row indices can shift without any device moving. */
static int
publish(H35Frame *old, H35Frame *next, char *kind, int status)
{
	char *names[H15MaxUsb], buf[112];
	int i, n, busy, events;
	H35Port *p;

	memset(names, 0, sizeof names);
	busy = events = 0;
	if(old)
		for(i = 0; i < old->count; i++)
			if(!locate(next, old->row+i))
				events++;
	for(i = 0; i < next->count; i++){
		p = next->row+i;
		busy += p->busy;
		names[i] = event(old, p, status);
		if(names[i])
			events++;
	}
	if(old && !status && !events)
		return 1;
	n = snprint(buf, sizeof buf, "H35_BEGIN kind=%s ports=%d\n", kind, next->count);
	if(n <= 0 || n >= (int)sizeof buf || write(1, buf, n) != n)
		return 0;
	if(old)
		for(i = 0; i < old->count; i++){
			p = old->row+i;
			if(!locate(next, p) && !row(p, "detached", "absent"))
				return 0;
		}
	for(i = 0; i < next->count; i++){
		p = next->row+i;
		if(names[i] && !row(p, names[i], p->busy ? "busy" : "idle"))
			return 0;
	}
	n = snprint(buf, sizeof buf, "H35_END events=%d idle=%d busy=%d auto-bind=no\n",
		events, next->count-busy, busy);
	return n > 0 && n < (int)sizeof buf && write(1, buf, n) == n;
}

/* Do not infer removals across a failed walk, a root change or a time gap. */
static int
observe(Session *s, H35Frame *next, long long now, int status)
{
	char *kind;
	H35Frame *old;

	old = s->last;
	kind = status ? "status" : "change";
	if(!old || now < s->stamp || now-s->stamp > GapMs ||
	   memcmp(old->roots, next->roots, sizeof next->roots)){
		kind = old || s->paused ? "reset" : "initial";
		old = 0;
	}
	if(!publish(old, next, kind, status))
		return 0;
	s->last = next;
	s->stamp = now;
	s->paused = 0;
	return 1;
}

static int
refresh(Session *s, int status)
{
	H35Frame *next;
	long long now;
	int ok;

	next = s->last == s->frame ? s->frame+1 : s->frame;
	ok = h35sample(next);
	now = millis();
	if(now < 0)
		return 0;
	if(ok)
		return observe(s, next, now, status);
	s->last = 0;
	s->stamp = now;
	if(s->paused && !status)
		return 1;
	s->paused = 1;
	return say("H35_PAUSED reason=inventory retry=auto\n");
}

int
h35watch(void)
{
	static Session session;
	char buf[128], line[7];
	long long now;
	int i, n, len, bad;

	memset(&session, 0, sizeof session);
	len = bad = 0;
	if(!say("H35_WATCH mode=ports auto-bind=no commands=status,quit\n") || !refresh(&session, 0))
		return 0;
	for(;;){
		n = h9input(buf, sizeof buf);
		if(n < 0)
			return n == -1 && say("H35_STOP eof\n");
		for(i = 0; i < n; i++){
			if(buf[i] != '\n'){
				if(buf[i] < ' ' || buf[i] > '~' || len == (int)sizeof line-1)
					bad = 1;
				else
					line[len++] = buf[i];
				continue;
			}
			line[len] = 0;
			if(!bad && !strcmp(line, "quit"))
				return say("H35_STOP quit\n");
			if(!bad && !strcmp(line, "status")){
				if(!refresh(&session, 1))
					return 0;
			}else if(!say("H35_DENIED use status or quit\n"))
				return 0;
			len = bad = 0;
		}
		now = millis();
		if(now < 0)
			return 0;
		if((now < session.stamp || now-session.stamp >= PollMs) && !refresh(&session, 0))
			return 0;
	}
}
