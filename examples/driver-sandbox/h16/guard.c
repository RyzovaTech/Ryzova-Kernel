/* SPDX-License-Identifier: GPL-3.0-only */
/* The broker alone holds attachment references and one-use permissions. */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#ifdef H24_RUNTIME
#include <unistd.h>
#endif
#include <string.h>
#define print printf
#endif
#include "h16.h"
#ifdef H20_RUNTIME
#include "../h20/h20.h"
#endif

#ifdef H17_RUNTIME
#include "../h17/h17.h"
#ifdef H18_RUNTIME
#include "../h18/h18.h"
#ifdef H23_RUNTIME
#include "../h23/h23.h"
#endif
#endif
#undef print
#define print h17print
#define Guardmain h17guard
#define Slotbase (h10slot()-1)
#else
#define Guardmain h3main
#define Slotbase 0
#endif

enum { Empty, Ready, Granted, Failed, Blocked };
static char *states[] = {"empty", "ready", "granted", "failed", "blocked"};

typedef struct Slot Slot;
struct Slot {
	int number, hub, port, candidate, state, restarted;
#ifdef H17_RUNTIME
	int attempts, delay;
#endif
	H11Match match;
	H8Review review;
	H16Driver *driver;
	char ticket[H9Ticket];
	H16Request request;
#ifdef H20_RUNTIME
	H20Set caps;
#endif
};

static Slot slots[H2MaxWorkers];
static int count, serial;

static int
report(Slot *s)
{
	if(!s->match.id)
		return print("H16_WAIT slot=%d hub=%d port=%d\n", s->number, s->hub, s->port) > 0;
#ifdef H20_RUNTIME
	if((s->state == Ready || s->state == Granted) &&
	   !h20show(&s->caps, s->number, s->state == Granted ? &s->request : 0))
		return 0;
#endif
	return print("H16_STATE slot=%d hub=%d port=%d id=%d driver=%s op=%s state=%s ticket=%s\n",
		s->number, s->hub, s->port, s->match.id, s->driver->name, s->driver->operation,
		states[s->state], s->ticket) > 0;
}

/* One sequence per broker process. A ticket names exactly one state. */
static int
transition(Slot *s, int state)
{
	if(state != Granted)
		memset(&s->request, 0, sizeof s->request);
	s->ticket[0] = 0;
	if(serial == H2MaxSerial)
		return 0;
	h9ticket(s->ticket, ++serial);
#ifdef H22_RUNTIME
	/* The single replacement has a disjoint ticket namespace even if
	 * the OS recycles a PID and a device number, or a clock repeats. */
	if(h22replacement()){
		if(!s->ticket[0] || strlen(s->ticket) >= H9Ticket-2)
			return 0;
		memmove(s->ticket+2, s->ticket, strlen(s->ticket)+1);
		s->ticket[0] = 'r';
		s->ticket[1] = '-';
	}
#endif
#ifdef H23_RUNTIME
	if(state == Blocked && s->state != Blocked && !h23send(H23Block))
		return 0;
#endif
	s->state = state;
	return s->ticket[0] && report(s);
}

static void
drop(Slot *s)
{
	if(s->match.id){
		h8disconnect();
		print("H16_DETACHED slot=%d id=%d\n", s->number, s->match.id);
	}
	s->state = Empty;
	s->candidate = s->restarted = 0;
#ifdef H17_RUNTIME
	s->attempts = s->delay = 0;
#endif
	s->ticket[0] = 0;
	s->driver = 0;
#ifdef H20_RUNTIME
	memset(&s->caps, 0, sizeof s->caps);
#endif
	memset(&s->match, 0, sizeof s->match);
	memset(&s->request, 0, sizeof s->request);
	memset(&s->review, 0, sizeof s->review);
}

/* Only a lost attachment sends a notice. Normal shutdown also uses
 * drop() to close pinned devices and must not trigger group recovery. */
static int
detached(Slot *s)
{
#ifdef H18_RUNTIME
	if(!h18notify())
		return 0;
#endif
	drop(s);
	return 1;
}

static int
present(Slot *s)
{
	return h9here(s->match.id, s->hub, s->port);
}

static int
current(Slot *s)
{
	return present(s) && h11same(&s->match) && present(s);
}

static int
changed(Slot *s)
{
	if(!present(s))
		return detached(s);
	/* A mismatch on a still-pinned device requires disconnect or exit. */
	return transition(s, Blocked);
}

/* Require two independent observations and two matching descriptor
 * snapshots. Keep failed probes quiet until the address disappears. */
static int
observe(Slot *s)
{
	H11Probe probe;
	H11Match match;
	H16Driver *driver;
	int id;

	h16switch((int)(s-slots));
	if(s->match.id){
		if(present(s))
			return 1;
		if(!detached(s))
			return 0;
	}
	id = h9find(s->hub, s->port);
	if(id < 0)
		return 0;
#ifdef H17_RUNTIME
	if(id != s->candidate)
		s->delay = s->attempts = 0;
	if(id && id == s->candidate){
		if(s->attempts >= H9Attempts)
			return 1;
		if(s->delay){
			s->delay--;
			return 1;
		}
	}
#endif
	if(!id)
		s->candidate = 0;
	if(!id || s->candidate == -id)
		return 1;
	if(s->candidate != id){
		s->candidate = id;
		return 1;
	}
	if(!h8connect(id) || !h9here(id, s->hub, s->port) ||
	   !h11snapshot(&probe) || probe.id != id || !h11match(&probe, &match) ||
	   !(driver = h16driver(&match)) || !driver->review(&match, &s->review) ||
#ifdef H20_RUNTIME
	   !h20identify(&s->caps, &probe, &match, &s->review) ||
#endif
	   !h11same(&match) || !h9here(id, s->hub, s->port)){
		h8disconnect();
		memset(&s->review, 0, sizeof s->review);
#ifdef H17_RUNTIME
		/* Device control may not yet be usable during enumeration.
		 * Retry control review only, never a grant or data operation. */
#ifdef H23_RUNTIME
		if(!h23send(H23Probe))
			return 0;
#endif
		s->attempts++;
		s->delay = 4*s->attempts;
		return print("H17_PROBE_FAILED slot=%d id=%d attempt=%d\n",
			s->number, id, s->attempts) > 0;
#else
		s->candidate = -id;
		return print("H16_UNAVAILABLE slot=%d id=%d\n", s->number, id) > 0;
#endif
	}
#ifdef H23_RUNTIME
	if(!h23send(H23Attach))
		return 0;
#endif
	s->match = match;
	s->driver = driver;
	return transition(s, Ready);
}

static int
rereview(Slot *s, int state)
{
	H8Review review;
#ifdef H21_RUNTIME
	H11Probe probe;
	H20Set caps;
#endif

	/* Neither a restart nor a controller review may switch the HID. */
	memset(&review, 0, sizeof review);
	if(!s->driver->review(&s->match, &review) ||
	   memcmp(&review, &s->review, sizeof review) || !current(s))
		return changed(s);
#ifdef H21_RUNTIME
	/* Rebuild the original menu from control data and trusted modules.
	 * Never substitute a different interface, package or program. */
	if(!h11snapshot(&probe) || probe.id != s->match.id ||
	   !h20identify(&caps, &probe, &s->match, &review) ||
	   memcmp(&caps, &s->caps, sizeof caps) || !current(s))
		return changed(s);
#endif
	return transition(s, state);
}

static int
redeem(Slot *s)
{
	H16Result result;
	int ok;
#ifdef H16_EXIT_TEST
	static int injected;
#endif

	/* Burn before I/O. Neither success nor a failed worker may replay it. */
	s->ticket[0] = 0;
	memset(&result, 0, sizeof result);
#ifdef H16_EXIT_TEST
	/* Separate guest test target. The real H7 child exits after the first
	 * authorized input frame, before sending the worker reply. */
	if(!injected && s->match.driver->probe != h11storage){
		injected = 1;
		fault = Fexit;
		print("H16_TEST exit-before-reply slot=%d\n", s->number);
	}
#endif
	ok = s->driver->execute(&s->match, &s->review, &s->request, &result);
#ifdef H16_EXIT_TEST
	fault = Fnormal;
#endif
	if(!current(s)){
#ifdef H25_RUNTIME
		/* A consumed run interrupted by detach or a changed identity
		 * has no publishable result. Report one abort before dropping
		 * the attachment, without attempting a restart on it. */
		if(!h23send(H23Abort) || print("H16_ABORT slot=%d\n", s->number) <= 0)
			return 0;
#endif
		return changed(s);
	}
	if(!ok){
#ifdef H23_RUNTIME
		if(!h23send(H23Abort))
			return 0;
#endif
		if(print("H16_ABORT slot=%d\n", s->number) <= 0)
			return 0;
#ifdef H21_RUNTIME
		/* Spend the attachment's sole restart before control review.
		 * No grant, worker or endpoint may survive or be replayed. */
		if(!s->restarted){
#ifdef H23_RUNTIME
			if(!h23send(H23Review))
				return 0;
#endif
			s->restarted = 1;
			memset(&s->request, 0, sizeof s->request);
			if(print("H21_REVIEW slot=%d reason=abort remaining=0\n", s->number) <= 0)
				return 0;
			if(!rereview(s, Ready))
				return 0;
#ifdef H23_RUNTIME
			if(s->state == Ready)
				return h23send(H23Restored);
#endif
			return 1;
		}
#endif
		return transition(s, s->restarted ? Blocked : Failed);
	}
	if(!s->driver->publish(s->number, &s->request, &result))
		return 0;
#ifdef H23_RUNTIME
	if(!h23send(H23Success))
		return 0;
#endif
	return transition(s, Ready);
}

#ifdef H17_RUNTIME
/* A controller review never clears a failure or a spent restart. */
static int
recover(Slot *s)
{
	if(!s->match.id){
		s->attempts = s->delay = s->candidate = 0;
		return report(s);
	}
	if(s->state == Blocked)
		return transition(s, Blocked);
	if(!current(s))
		return changed(s);
	return rereview(s, s->state == Failed ? Failed : Ready);
}
#endif

static int
prepare(Slot *s, int n, char **args)
{
#ifdef H20_RUNTIME
	return h20prepare(&s->caps, s->driver, &s->review, &s->request, n, args);
#else
	return n > 0 && !strcmp(args[0], s->driver->operation) &&
		s->driver->prepare(&s->review, &s->request, n-1, args+1);
#endif
}

/* A zero return stops the broker. Only quit or clean EOF report success. */
static int
command(char *line, int *ok)
{
	Slot *s;
	char *a[8] = {0};
	int i, n, slot;

	for(n = 0; *line;){
		if(*line == ' ' || n == 8)
			goto denied;
		a[n++] = line;
		while(*line && *line != ' ')
			line++;
		if(*line){
			*line++ = 0;
			if(!*line)
				goto denied;
		}
	}
	if(n == 1 && !strcmp(a[0], "quit")){
		*ok = 1;
		return 0;
	}
	if(n == 1 && !strcmp(a[0], "status")){
		for(i = 0; i < count; i++)
			if(!report(slots+i))
				return 0;
		return 1;
	}
#ifdef H17_RUNTIME
	if(n == 1 && !strcmp(a[0], "recover"))
		return recover(slots);
#ifdef H24_RUNTIME
	/* Only the supervisor can send this private, argument-free verb.
	 * Recheck this attachment without consuming or renewing its restart
	 * allowance. A transition to Ready discards any unused grant. */
	if(n == 1 && !strcmp(a[0], "resume")){
		s = slots;
		if(!s->match.id || (s->state != Ready && s->state != Granted))
			return report(s);
		if(!current(s))
			return changed(s);
		if(!rereview(s, Ready))
			return 0;
		return s->state == Ready ? H24Confirmed : 1;
	}
#endif
#endif
	if(n < 3 || !(slot = h6address(a[1])))
		goto denied;
	slot -= Slotbase;
	if(slot < 1 || slot > count)
		goto denied;
	s = slots+slot-1;
	if(!s->match.id || !s->ticket[0] || strcmp(a[2], s->ticket))
		return print("H16_DENIED stale or wrong slot\n") > 0;
	h16switch(slot-1);
	if(n == 3 && s->state == Granted && !strcmp(a[0], "revoke"))
		return transition(s, Ready);
	if(s->state == Blocked)
		goto denied;
	if(!current(s))
		return changed(s);
	if(n == 3 && s->state == Granted && !strcmp(a[0], "run"))
		return redeem(s);
	if(n == 3 && s->state == Failed && !strcmp(a[0], "restart")){
		s->restarted = 1;
		return rereview(s, Ready);
	}
	if(n >= 4 && s->state == Ready && !strcmp(a[0], "grant")){
		if(prepare(s, n-3, a+3)){
			if(!current(s))
				return changed(s);
			return transition(s, Granted);
		}
		memset(&s->request, 0, sizeof s->request);
	}
denied:
	return print("H16_DENIED command or permission\n") > 0;
}

int
Guardmain(int argc, char **argv)
{
	Slot *s;
	char chunk[128], line[H9Line];
	int i, j, n, ok, used, bad, result;

	if(argc < 4 || argc > 2+2*H2MaxWorkers || argc%2 ||
	   strcmp(argv[1], "guard") || !h8dedicated())
		goto invalid;
	count = (argc-2)/2;
	for(i = 0; i < count; i++){
		s = slots+i;
		s->number = Slotbase+i+1;
		if(!(s->hub = h6address(argv[2+2*i])) || !(s->port = h6address(argv[3+2*i])))
			goto invalid;
		for(j = 0; j < i; j++)
			if(slots[j].hub == s->hub && slots[j].port == s->port)
				goto invalid;
	}
	if(print("H16_GUARD slots=%d auto-bind=no\n", count) <= 0)
		return 0;
	ok = used = bad = 0;
	for(;;){
		n = h9input(chunk, sizeof chunk);
		if(n < 0){
			ok = n == -1;
			break;
		}
		for(i = 0; i < count; i++)
			if(!observe(slots+i))
				goto done;
		for(i = 0; i < n; i++){
			if(chunk[i] == '\n'){
				line[used] = 0;
				result = 1;
				if(bad)
					print("H16_DENIED line\n");
				else
					result = command(line, &ok);
				if(!result)
					goto done;
#ifdef H17_RUNTIME
#ifdef H24_RUNTIME
				if(result == H24Confirmed){
					if(write(0, "=", 1) != 1)
						goto done;
				}else
#endif
				if(!h10done())
					goto done;
#endif
				bad = used = 0;
			}else if(chunk[i] < ' ' || chunk[i] > '~' || used == H9Line-1)
				bad = 1;
			else if(!bad)
				line[used++] = chunk[i];
		}
	}
done:
	for(i = 0; i < count; i++){
		h16switch(i);
		drop(slots+i);
	}
	return print("H16_STOP slots=%d\n", count) > 0 && ok;
invalid:
	print("H16_DENIED use guard HUB PORT [HUB PORT ...] in dedicated USB guest\n");
	return 0;
}
