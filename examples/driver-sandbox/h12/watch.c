/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#define print printf
#endif
#include "h12.h"
#ifdef H13_RUNTIME
#include "../h13/h13.h"
#endif

typedef struct Monitor Monitor;
struct Monitor {
	H12Port port;
	int candidate, attempts;
};

static void
release(Monitor *w)
{
	H12Port *p = &w->port;

	if(p->match.id){
		h8disconnect();
		print("H12_DETACHED generation=%d\n", p->generation);
	}
	memset(&p->match, 0, sizeof p->match);
	p->ticket[0] = 0;
	w->candidate = w->attempts = 0;
}

static void
report(H12Port *p)
{
	if(p->match.id)
		print("H12_ATTACHED id=%d generation=%d ticket=%s\n", p->match.id, p->generation, p->ticket);
	else
		print("H12_WAITING hub=%d port=%d\n", p->hub, p->port);
}

/* Discovery uses only the control endpoint. Hold it open for the lifetime
 * of the approval. Never transfer this approval across a failed operation. */
static int
observe(Monitor *w)
{
	H12Port *p = &w->port;
	H11Probe probe;
	H11Match match;
	int id;

	if(p->match.id){
		if(h9here(p->match.id, p->hub, p->port))
			return 1;
		release(w);
	}
	id = h9find(p->hub, p->port);
	if(id < 0)
		return 0;
	if(w->candidate != id){
		w->candidate = id;
		w->attempts = 0;
		return 1;
	}
	if(!id || w->attempts == H9Attempts)
		return 1;
	if(p->generation == H2MaxSerial)
		return 0;
	if(!h8connect(id) || !h9here(id, p->hub, p->port) ||
	   !h11snapshot(&probe) || probe.id != id || !h11match(&probe, &match) ||
	   match.driver->probe != h11storage || !h9here(id, p->hub, p->port)){
		h8disconnect();
		if(++w->attempts == H9Attempts)
			print("H12_BLOCKED rescan or reconnect\n");
		return 1;
	}
	p->match = match;
	h9ticket(p->ticket, ++p->generation);
	report(p);
	return 1;
}

static int
number(char *s, unsigned *out)
{
	unsigned n, d;

	if(!*s || (*s == '0' && s[1]))
		return 0;
	n = 0;
	for(; *s; s++){
		d = *s-'0';
		if(d > 9 || n > (0xffffffffU-d)/10)
			return 0;
		n = n*10+d;
	}
	*out = n;
	return 1;
}

static int
command(Monitor *w, char *s)
{
	H12Port *p = &w->port;
	char *a[4];
	int n, sizeonly, ok;
	unsigned lba, count;

	for(n = 0; *s;){
		if(*s == ' ' || n == 4)
			goto invalid;
		a[n++] = s;
		while(*s && *s != ' ')
			s++;
		if(*s){
			*s++ = 0;
			if(!*s)
				goto invalid;
		}
	}
	if(n == 1 && !strcmp(a[0], "quit"))
		return 0;
	if(n == 1 && (!strcmp(a[0], "status") || !strcmp(a[0], "rescan"))){
		if(!strcmp(a[0], "rescan"))
			release(w);
		report(p);
		return 1;
	}
#ifdef H13_RUNTIME
	if((n == 2 && !strcmp(a[0], "parts")) || ((n == 3 || n == 4) && h13op(a[0]))){
		if(n == 4 && (a[2][0] < '1' || a[2][0] > '4' || a[2][1]))
			goto invalid;
		if(!p->match.id || strcmp(a[1], p->ticket))
			goto stale;
		ok = h13request(p, n == 2 ? H14Parts : h13op(a[0]),
			n == 4 ? a[2][0]-'0' : 0, n == 2 ? 0 : a[n-1]);
	}else
#endif
	{
		sizeonly = n == 2 && !strcmp(a[0], "size");
		lba = count = 0;
		if(!sizeonly && (n != 4 || strcmp(a[0], "read") || !number(a[2], &lba) ||
		   !number(a[3], &count) || !count || count > H12Max/512))
			goto invalid;
		if(!p->match.id || strcmp(a[1], p->ticket))
			goto stale;
		ok = h12request(p, sizeonly, lba, count);
	}
	if(!ok){
		print("H12_ABORTED generation=%d\n", p->generation);
		release(w);
	}
	return 1;
stale:
	print("H12_DENIED stale or missing attachment\n");
	return 1;
invalid:
	print("H12_DENIED command\n");
	return 1;
}

int
h12watch(int argc, char **argv)
{
	Monitor w;
	char chunk[128], line[128];
	int i, n, used, bad, ok;

	memset(&w, 0, sizeof w);
	if(argc != 4 || !(w.port.hub = h6address(argv[2])) ||
	   !(w.port.port = h6address(argv[3])) || !h8dedicated()){
		print("H12_DENIED use watch HUB PORT in dedicated USB guest\n");
		return 0;
	}
	print("H12_WATCH hub=%d port=%d auto-bind=no\n", w.port.hub, w.port.port);
	used = bad = ok = 0;
	for(;;){
		n = h9input(chunk, sizeof chunk);
		if(n < 0){
			ok = n == -1;
			break;
		}
		if(!observe(&w))
			break;
		for(i = 0; i < n; i++){
			if(chunk[i] == '\n'){
				line[used] = 0;
				if(bad)
					print("H12_DENIED line\n");
				else if(!command(&w, line)){
					ok = 1;
					goto done;
				}
				used = bad = 0;
			}else if(chunk[i] < ' ' || chunk[i] > '~' || used == sizeof line-1)
				bad = 1;
			else if(!bad)
				line[used++] = chunk[i];
		}
	}
done:
	release(&w);
	print("H12_STOP generations=%d\n", w.port.generation);
	return ok;
}
