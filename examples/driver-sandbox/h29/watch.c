/* SPDX-License-Identifier: GPL-3.0-only */
/* Foreground, read-only USB monitoring. No review, binding or data path. */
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
#include "h29.h"
#ifdef H33_RUNTIME
#include "../h33/h33.h"
#endif
#ifdef H30_RUNTIME
#include "../h30/h30.h"
#endif
#ifdef H31_RUNTIME
#include "../h31/h31.h"
#endif
#ifdef H32_RUNTIME
#include "../h32/h32.h"
#endif

static H29Frame frames[2];

static long long
millis(void)
{
#ifdef H9_NATIVE
	return nsec()/1000000;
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

/* Slots and group numbers can change when an unrelated port empties. */
static int
locate(H29Frame *f, H29Location *p)
{
	int i;

	for(i = 0; i < f->count; i++)
		if(f->loc[i].hub == p->hub && f->loc[i].port == p->port)
			return i;
	return -1;
}

static char*
delta(H29Frame *old, H29Frame *next, int i, int hardware)
{
	H11Probe *a, *b;
	H27Device *left, *right;
	H4Package *x, *y;
	int j, k;

	j = locate(old, next->loc+i);
	if(j < 0)
		return "attached";
	left = old->dev+j;
	right = next->dev+i;
	a = &left->probe;
	b = &right->probe;
	if(old->loc[j].physical != next->loc[i].physical || old->loc[j].address != next->loc[i].address ||
	   a->id != b->id || a->active != b->active || a->length != b->length ||
	   memcmp(a->device, b->device, H6Device) || memcmp(a->config, b->config, a->length))
		return "changed";
	if(hardware)
		return 0;
	for(k = 0; k < left->inventory.count; k++){
		x = left->iface[k].source;
		y = right->iface[k].source;
		if(strcmp(h28reason(left, &old->registry, k), h28reason(right, &next->registry, k)) ||
		   (!x != !y) || (x && y && strcmp(x->token, y->token)))
			return "compatibility";
	}
	return 0;
}

static int
portevent(char *name, H29Location *p)
{
	char buf[96];
	int n;

	n = snprint(buf, sizeof buf, "H29_PORT event=%s hub=%d port=%d\n", name, p->hub, p->port);
	return n > 0 && n < (int)sizeof buf && write(1, buf, n) == n;
}

static int
publish(H29Frame *old, H29Frame *next, int hardware, int status, int reset)
{
	char *event[H10Ports], *kind, buf[128];
	int i, n, events, candidates;
	H29Location *p;

	if(old && memcmp(old->roots, next->roots, sizeof old->roots)){
		old = 0;
		reset = 1;
	}
	kind = old ? (status ? "status" : "change") : (reset ? "reset" : "initial");
	events = candidates = 0;
	if(old)
		for(i = 0; i < old->count; i++)
			if(locate(next, old->loc+i) < 0)
				events++;
	for(i = 0; i < next->count; i++){
		candidates += next->dev[i].matched;
		event[i] = old ? delta(old, next, i, hardware) : "present";
		if(!event[i] && status)
			event[i] = "present";
		if(event[i])
			events++;
	}
#ifdef H30_RUNTIME
	h30frame(next->count, candidates, reset);
#endif
	if(old && !status && !events)
		return 1;
	n = snprint(buf, sizeof buf, "H29_BEGIN kind=%s ports=%d\n", kind, next->count);
	if(n <= 0 || n >= (int)sizeof buf || write(1, buf, n) != n)
		return 0;
	if(old)
		for(i = 0; i < old->count; i++)
			if(locate(next, old->loc+i) < 0){
				if(!portevent("detached", old->loc+i))
					return 0;
#ifdef H30_RUNTIME
				h30port("detached", old, i, next, -1);
#endif
			}
	for(i = 0; i < next->count; i++){
		if(!event[i])
			continue;
		p = next->loc+i;
		if(!portevent(event[i], p) ||
		   !h28show(next->dev+i, hardware ? 0 : &next->registry, i+1, next->groups[i], p->hub, p->port))
			return 0;
#ifdef H30_RUNTIME
		h30port(event[i], old, old ? locate(old, p) : -1, next, i);
#endif
	}
	n = snprint(buf, sizeof buf, "H29_END events=%d candidates=%d auto-bind=no\n", events, candidates);
	return n > 0 && n < (int)sizeof buf && write(1, buf, n) == n;
}

static int
observe(H29Frame **last, char **paused, int hardware, int status)
{
	H29Frame *next;
	char *error, buf[96];
	int n;

	next = *last == frames ? frames+1 : frames;
	error = h29sample(next, hardware);
#ifdef H30_RUNTIME
	h30sample(millis(), error);
#endif
	if(error){
		/* Do not infer any removals or replacements across a gap. */
		*last = 0;
		if(!status && *paused && !strcmp(error, *paused))
			return 1;
		*paused = error;
		n = snprint(buf, sizeof buf, "H29_PAUSED reason=%s retry=auto\n", error);
		return n > 0 && n < (int)sizeof buf && write(1, buf, n) == n;
	}
	if(!publish(*last, next, hardware, status, *paused != 0))
		return 0;
	*last = next;
	*paused = 0;
	return 1;
}

static int
refresh(H29Frame **last, char **paused, int hardware, int status)
{
	if(!observe(last, paused, hardware, status))
		return 0;
#ifdef H31_RUNTIME
	if(!h31flush())
		return 0;
#endif
#ifdef H32_RUNTIME
	return h32flush(*last);
#else
	return 1;
#endif
}

static int
othercommand(char *line)
{
#ifdef H30_RUNTIME
	int result;

	if(line){
		result = h30query(line);
		if(result >= 0)
			return result;
	}
#ifdef H31_RUNTIME
#ifdef H32_RUNTIME
#ifdef H33_RUNTIME
	return say("H29_DENIED use status, history, alerts, follow, guide [hub port], health or quit\n");
#else
	return say("H29_DENIED use status, history [hub port], alerts [hub port], follow [hub port], health or quit\n");
#endif
#else
	return say("H29_DENIED use status, history [hub port], alerts [hub port], health or quit\n");
#endif
#else
	return say("H29_DENIED use status, history [hub port], health or quit\n");
#endif
#else
	(void)line;
	return say("H29_DENIED use status or quit\n");
#endif
}

int
h29watch(int hardware)
{
	H29Frame *last;
	char *paused, buf[128], line[16];
	long long then, now;
	int i, n, len, bad;

	last = 0;
	paused = 0;
	len = bad = 0;
#ifdef H30_RUNTIME
	now = millis();
	if(now < 0)
		return 0;
	h30start(hardware, now);
#endif
	if(!say(hardware ? "H29_WATCH mode=hardware auto-bind=no commands=status,quit\n" :
		"H29_WATCH mode=installed auto-bind=no commands=status,quit\n") ||
#ifdef H30_RUNTIME
	   !say("H30_READY commands=history,health filter=history HUB PORT\n") ||
#endif
#ifdef H31_RUNTIME
	   !say("H31_READY commands=alerts [hub port] threshold=3 window_ms=60000\n") ||
#endif
#ifdef H32_RUNTIME
	   !say("H32_READY commands=follow [hub port] steady_ms=5000 max_gap_ms=3000\n") ||
#endif
#ifdef H33_RUNTIME
	   !say("H33_READY commands=guide [hub port] mode=read-only\n") ||
#endif
	   !refresh(&last, &paused, hardware, 0))
		return 0;
	then = millis();
	for(;;){
		n = h9input(buf, sizeof buf);
		if(n < 0)
			return n == -1 && say("H29_STOP eof\n");
		now = millis();
		if(now < 0 || then < 0)
			return 0;
		if(now < then || now-then >= 1000){
			if(!refresh(&last, &paused, hardware, 0))
				return 0;
			then = millis();
		}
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
				return say("H29_STOP quit\n");
			if(!bad && !strcmp(line, "status")){
				if(!refresh(&last, &paused, hardware, 1))
					return 0;
				then = millis();
#ifdef H33_RUNTIME
			}else if(!bad && !strncmp(line, "guide", 5)){
				int result;

				result = h33guide(line, last, paused, hardware);
				if(!result || (result < 0 && !othercommand(0)))
					return 0;
#endif
			}else if(!othercommand(bad ? 0 : line))
				return 0;
			len = bad = 0;
		}
	}
}
