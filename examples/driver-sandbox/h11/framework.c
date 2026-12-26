/* SPDX-License-Identifier: GPL-3.0-only */
/* Fixed, reviewed class drivers. Probing is a pure operation. */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#define print printf
#endif
#include "h11.h"
#ifdef H12_RUNTIME
#include "../h12/h12.h"
#endif

#ifdef H15_RUNTIME
#include "../h15/h15.h"
#endif

static int
hidprobe(H11Probe *p, H11Match *m)
{
	H8Device dev;

	if(!h9parse(&dev, p->id, p->device, H6Device, p->config, p->length, p->active))
		return 0;
	strcpy(m->token, dev.token);
	return 1;
}

static int
hidrequest(H11Match *m, int scan, int n, char **args)
{
	if(scan)
		return h8request(0, 0, 0, 0, 0);
	if(n < 4 || n > 4*H8Max || n%4)
		return 0;
	return h8request(0, n/4, m->token, args, 0);
}

static H11Driver drivers[] = {
	{"hid.report.v1", hidprobe, hidrequest},
	{"storage.capacity.v1", h11storage, h11capacity},
};

int
h11match(H11Probe *p, H11Match *out)
{
	H11Match match, candidate;
	unsigned i;

	if(!p || !out || p->id < 1 || p->id > 127 || p->length < 9 || p->length > H8Config)
		return 0;
	memset(&match, 0, sizeof match);
	for(i = 0; i < sizeof drivers/sizeof drivers[0]; i++){
		memset(&candidate, 0, sizeof candidate);
		if(!drivers[i].probe(p, &candidate))
			continue;
		if(match.driver || !candidate.token[0])
			return 0;
		match = candidate;
		match.id = p->id;
		match.driver = &drivers[i];
	}
	if(!match.driver)
		return 0;
	*out = match;
	return 1;
}

#ifndef H16_RUNTIME
/* Pin one control channel across discovery, approval and class dispatch. */
int
h3main(int argc, char **argv)
{
	H11Probe p;
	H11Match m;
	int scan, id, ok;

#ifdef H15_RUNTIME
	if(argc > 1 && (!strcmp(argv[1], "list") || !strcmp(argv[1], "find") || !strcmp(argv[1], "select")))
		return h15command(argc, argv);
#endif
#ifdef H12_RUNTIME
	if(argc > 1 && !strcmp(argv[1], "watch"))
		return h12watch(argc, argv);
#endif
	scan = argc == 3 && !strcmp(argv[1], "scan");
	if((!scan && (argc < 5 || argc > 5+4*H8Max || strcmp(argv[1], "run"))) ||
	   !(id = h6address(argv[2])) || !h8dedicated()){
		print("H11_DENIED dedicated USB guest and valid request required\n");
		return 0;
	}
	ok = 0;
	if(!h8connect(id) || !h11snapshot(&p) || p.id != id || !h11match(&p, &m))
		print("H11_DENIED unsupported or unavailable\n");
	else if(!scan && (strcmp(argv[3], m.driver->name) || strcmp(argv[4], m.token)))
		print("H11_DENIED driver or device\n");
	else{
		ok = m.driver->request(&m, scan, scan ? 0 : argc-5, scan ? 0 : argv+5);
		if(!ok)
			print("H11_DENIED class request\n");
		else if(scan){
			print("H11_MATCH driver=%s auto-bind=no\n", m.driver->name);
			print("H11_DEVICE %s\n", m.token);
		}
	}
	h8disconnect();
	return ok;
}
#endif
