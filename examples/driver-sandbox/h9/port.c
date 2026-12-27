/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#endif
#include "h9.h"

/* Keep both existing configuration grammars strict. The single-interface
 * adapter uses the same bindings and report worker as a composite route. */
int
h9parse(H8Device *out, int id, unsigned char *d, int nd,
	unsigned char *c, int nc, int active)
{
	H6Candidate one;
	int length;

	if(nc != H6Config)
		return h8parse(out, id, d, nd, c, nc, active);
	if(!out || !h6parse(&one, id, d, nd, c, nc, active))
		return 0;
	length = c[25] | (c[26]<<8);
	if(length > H7Descriptor)
		return 0;
	memset(out, 0, sizeof *out);
	out->count = 1;
	out->iface[0].port = one.port;
	out->iface[0].report = length;
	strcpy(out->token, one.token);
	return 1;
}

/* Only the first kernel-formatted line belongs to the port inventory.
 * The following device-provided strings may contain misleading text. */
int
h9fields(char *line, int *hub, int *port, int *busy, char **fields)
{
	char *s;
	int n;

	if(!line || !hub || !port || !busy || !fields)
		return 0;
	s = strchr(line, '\n');
	if(!s)
		return 0;
	*s = 0;
	n = 0;
	for(s = line; *s;){
		if(n == H9Fields || *s == ' ')
			return 0;
		fields[n++] = s;
		while(*s && *s != ' ')
			s++;
		if(*s)
			*s++ = 0;
	}
	if(n != H9Fields || strcmp(fields[0], "enabled") || strcmp(fields[1], "control") ||
	   strcmp(fields[2], "rw") || strcmp(fields[17], "hub") || strcmp(fields[19], "port") ||
	   strcmp(fields[21], "rootport") || strcmp(fields[23], "addr") ||
	   (strcmp(fields[25], "busy") && strcmp(fields[25], "idle")))
		return 0;
	*busy = !strcmp(fields[25], "busy");
	*hub = h6address(fields[18]);
	*port = h6address(fields[20]);
	return (*hub && *port) || (!strcmp(fields[18], "0") && !strcmp(fields[20], "0"));
}

int
h9location(char *line, int *hub, int *port, int *busy)
{
	char *fields[H9Fields];

	return h9fields(line, hub, port, busy, fields);
}

int
h9match(char *line, int hub, int port, int pinned)
{
	int h, p, busy;

	return hub > 0 && port > 0 && h9location(line, &h, &p, &busy) &&
		h == hub && p == port && busy == (pinned != 0);
}
