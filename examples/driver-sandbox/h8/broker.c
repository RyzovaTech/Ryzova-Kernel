/* SPDX-License-Identifier: GPL-3.0-only */
/* A batch has one device approval and one independent approval per route. */
#ifdef H8_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#include <stdio.h>
#define print printf
#endif
#include "h8.h"

#ifdef H10_RUNTIME
#include "../h10/h10.h"
#undef print
#ifdef H17_RUNTIME
#include "../h17/h17.h"
#define print h17print
#else
#define print h10print
#endif
#endif

typedef struct Route Route;
struct Route {
	H8Interface *iface;
	unsigned char report[H7Descriptor+1];
	H5Program program;
	char *approval;
	H7Session worker;
	H2Event result;
	int fd, restore;
};

static H4Registry registry;
static H8Device dev;
static Route routes[H8Max];

static void
binding(char *out, H8Interface *f, unsigned char *report)
{
	unsigned char id;

	id = f->port.number;
	h7hex(out, &id, 1);
	h7hex(out+2, report, f->report);
}

static int
inspect(H8Review *review)
{
	H7Session worker;
	H5Program pass = {{1, Pointer, 2, 1, H5Pass}};
	unsigned char report[H7Descriptor+1];
	char token[H5Token], bind[H8Binding];
	H8Interface *f;
	int i, kind;

	if(review)
		strcpy(review->device, dev.token);
	print("H8_DEVICE %s\n", dev.token);
	for(i = 0; i < dev.count; i++){
		f = &dev.iface[i];
		if(!f->report){
			print("H8_SKIP interface=%d class=%d\n", i, (int)f->port.key.classcode);
			continue;
		}
		kind = f->port.key.protocol;
		pass.bytes[1] = kind;
		h5token(&pass, token);
		memset(&worker, 0, sizeof worker);
		if(!h8descriptor(f, report) ||
		   !h7open(&worker, kind, report, f->report, f->port.maximum, &pass, token) ||
		   !h7close(&worker))
			return 0;
		binding(bind, f, report);
		if(review)
			strcpy(review->binding[i], bind);
		print("H8_SCAN interface=%d endpoint=%d bytes=%d id=%d package=%s\n",
			i, (int)f->port.endpoint&15, worker.length, worker.id,
			h4choice(h4pick(&registry, &f->port.key)));
		print("H8_BIND %s\n", bind);
	}
	return 1;
}

/* No worker or interrupt endpoint until the entire request is approved. */
static int
approve(int count, char **args)
{
	int i, id, used;
	Route *r;
	H8Interface *f;
	H4Package *package;
	char bind[H8Binding];

	used = 0;
	for(i = 0; i < count; i++, args += 4){
		if(args[0][0] != '0' || args[0][1] < '0' || args[0][1] > '9')
			return 0;
		id = args[0][1]-'0';
		if(id >= dev.count || (used & (1<<id)))
			return 0;
		used |= 1<<id;
		r = &routes[i];
		r->fd = -1;
		r->iface = f = &dev.iface[id];
		if(!f->report || !h8descriptor(f, r->report))
			return 0;
		binding(bind, f, r->report);
		package = h4pick(&registry, &f->port.key);
		r->approval = args[3];
		if(strcmp(bind, args[0]) || !package || strcmp(package->token, args[1]) ||
		   !h5load(&r->program, args[2], r->approval) ||
		   !h5valid(&r->program, f->port.key.protocol) ||
		   (f->port.key.protocol == Keyboard && r->program.bytes[2] < 2))
			return 0;
	}
	return 1;
}

static int
unchanged(int count, int checkmode)
{
	H8Device current;
	unsigned char desc[H7Descriptor+1];
	Route *r;
	int i;

	if(!h8snapshot(&current) || strcmp(current.token, dev.token))
		return 0;
	for(i = 0; i < count; i++){
		r = &routes[i];
		if(!h8descriptor(r->iface, desc) || memcmp(desc, r->report, r->iface->report) ||
		   (checkmode && h8protocol(r->iface->port.number) != 1))
			return 0;
	}
	return 1;
}

static int
acquire(int count)
{
	Route *r;
	H2Port *p;
	int i, mode;

	if(count < 1 || count > H8Max)
		return 0;
	for(i = 0; i < count; i++){
		r = &routes[i];
		p = &r->iface->port;
		if(!h7open(&r->worker, p->key.protocol, r->report, r->iface->report,
		   p->maximum, &r->program, r->approval))
			return 0;
	}
	for(i = 0; i < count; i++){
		r = &routes[i];
		r->fd = h8open(r->iface);
		if(r->fd < 0)
			return 0;
	}
	if(!unchanged(count, 0))
		return 0;
	for(i = 0; i < count; i++){
		r = &routes[i];
		p = &r->iface->port;
		mode = h8protocol(p->number);
		if(mode == 0){
			r->restore = 1;
			if(!h8select(p->number, 1))
				return 0;
		}else if(mode != 1)
			return 0;
	}
	return unchanged(count, 1);
}

static int
sample(int count)
{
	Route *r;
	H2Event release;
	unsigned char data[H7Packet+1];
	int i, n;

	if(!acquire(count))
		return 0;
	print("H8_READY workers=%d protocol=report\n", count);
	for(i = 0; i < count; i++){
		r = &routes[i];
		n = h8read(r->fd, data);
		if(!h7read(&r->worker, data, n, &r->result))
			return 0;
		if(r->result.profile == Keyboard){
			n = h8read(r->fd, data);
			if(!h7read(&r->worker, data, n, &release))
				return 0;
		}
	}
	return unchanged(count, 1);
}

/* Failure on one route must not skip cleanup of its siblings. */
static int
releaseall(int count)
{
	Route *r;
	int i, ok;

	ok = 1;
	for(i = count-1; i >= 0; i--){
		r = &routes[i];
		if(r->worker.pid && !h7close(&r->worker))
			ok = 0;
		if(r->restore && !h8select(r->iface->port.number, 0))
			ok = 0;
		if(r->fd >= 0 && !h8close(r->fd))
			ok = 0;
	}
	return ok;
}

static void
publish(int count)
{
	H2Event *e;
	int i, id;

	for(i = 0; i < count; i++){
		id = routes[i].iface->port.number;
		e = &routes[i].result;
		if(e->profile == Pointer)
			print("H8_POINTER interface=%d buttons=%d dx=%d dy=%d\n", id, e->a, e->b, e->c);
		else
			print("H8_KEYBOARD interface=%d keys=%d modifiers=%d released=yes\n", id, e->a, e->b);
	}
}

#ifdef H10_RUNTIME
/* The supervisor acquires the registry before forking any port. Each
 * child inherits a private copy and the lock remains held until exit. */
static int held;

int
h10hold(void)
{
	held = h4lock(&registry);
	return held;
}
#else
#define held 0
#endif

/* A nonzero ID opens a one-shot H8 session. Zero uses H9's pinned
 * control channel. H10 holds the registry across all port requests. */
int
h8request(int id, int count, char *token, char **args, H8Review *review)
{
	int ok;

	if(count < 0 || count > H8Max || (count && (!token || !args)))
		return 0;
	if(review)
		memset(review, 0, sizeof *review);
	if(!held && !h4lock(&registry)){
		print("H8_DENIED registry\n");
		return 0;
	}
	ok = 0;
	memset(routes, 0, sizeof routes);
	if((id && !h8connect(id)) || !h8snapshot(&dev))
		print("H8_DENIED composite configuration\n");
	else if(!count)
		ok = inspect(review);
	else if(strcmp(dev.token, token) || !approve(count, args))
		print("H8_DENIED approval\n");
	else{
		ok = sample(count);
		if(!releaseall(count))
			ok = 0;
	}
	if(id)
		h8disconnect();
	if((!held && !h4unlock()) || !ok)
		return 0;
	if(count)
		publish(count);
	return 1;
}

#ifdef H16_RUNTIME
#include "../h16/h16.h"

#ifdef H20_RUNTIME
#include "../h20/h20.h"
H4Package*
h20pick(Rzdevkey *key)
{
	return held ? h4pick(&registry, key) : 0;
}
#endif

/* Record report bindings using control transfers only. The H7 worker
 * still parses the descriptor at execution, before opening data. */
int
h16inspect(H11Match *match, H8Review *review)
{
	unsigned char desc[H7Descriptor+1];
	H8Interface *f;
	int i;

	if(!h8snapshot(&dev) || strcmp(dev.token, match->token))
		return 0;
	strcpy(review->device, dev.token);
	for(i = 0; i < dev.count; i++){
		f = dev.iface+i;
		if(!f->report)
			continue;
		if(!h8descriptor(f, desc))
			return 0;
		binding(review->binding[i], f, desc);
	}
	return 1;
}

/* NULL result validates a grant without starting a worker. Repeat every
 * check under the registry lock at redemption. Delay publication
 * until the caller has rechecked the pinned port and consumed the grant. */
int
h16sample(H8Review *review, char **args, H2Event *result)
{
	int ok;

	if(!held && !h4lock(&registry))
		return 0;
	memset(routes, 0, sizeof routes);
	ok = h8snapshot(&dev) && !strcmp(dev.token, review->device) && approve(1, args);
	if(ok && result){
		ok = sample(1);
		if(!releaseall(1))
			ok = 0;
		if(ok)
			*result = routes[0].result;
	}
	memset(routes, 0, sizeof routes);
	return (held || h4unlock()) && ok;
}
#endif

#ifndef H9_RUNTIME
int
h3main(int argc, char **argv)
{
	int scan, count, id;

	scan = argc == 3 && !strcmp(argv[1], "scan");
	if(!scan && (argc < 8 || argc > 4+4*H8Max || (argc-4)%4 || strcmp(argv[1], "run"))){
		print("usage: h8usb scan ID | run ID DEVICE BIND PACKAGE MODULE APPROVAL [...]\n");
		return 0;
	}
	count = scan ? 0 : (argc-4)/4;
	id = h6address(argv[2]);
	if(!id || !h8dedicated()){
		print("H8_DENIED dedicated USB guest and numeric address required\n");
		return 0;
	}
	if(scan)
		return h8request(id, 0, 0, 0, 0);
	return h8request(id, count, argv[3], argv+4, 0);
}
#endif
