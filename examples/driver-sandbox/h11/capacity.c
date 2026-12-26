/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#define capacity(b, n) print("H11_CAPACITY block=%ud bytes=%llud\n", b, n)
#else
#include <stdio.h>
#include <string.h>
#define print printf
#define capacity(b, n) printf("H11_CAPACITY block=%u bytes=%llu\n", b, n)
#endif
#include "h11.h"

int
h11same(H11Match *m)
{
	H11Probe p;
	H11Match current;

	return h11snapshot(&p) && h11match(&p, &current) && m->driver == current.driver &&
		current.id == m->id && current.in == m->in && current.out == m->out &&
		!strcmp(current.token, m->token);
}

static int
interpret(unsigned char *frame, H11Capacity *out)
{
	unsigned char ready[H2Ready], reply[H11Reply];
	int pid, fd, ok;

	pid = h2start(H11Disk, &fd);
	if(pid <= 0)
		return 0;
	ok = h2recv(fd, ready, sizeof ready) && !memcmp(ready, "h11ok", H2Ready) &&
		h2send(fd, frame, H11Frame) && h2recv(fd, reply, sizeof reply) &&
		h11answer(frame, reply, out);
	return h2stop(pid, fd) && ok;
}

/* Newly attached media can reject the first command. Retry this fixed
 * read once only for a correlated command failure with full residue.
 * Never retry a transport error, phase error, short reply or bad tag. */
static int
exchange(H11Match *m, int in, int out, unsigned char *frame)
{
	unsigned char cmd[H11Command], *status;
	unsigned tag;
	int i;

	tag = h11tag();
	status = frame+4+H11Data;
	for(i = 0; i < 2; i++){
		h11command(cmd, tag+i);
		memcpy(frame, cmd+4, 4);
		if(!h11same(m) || !h11send(out, cmd, H11Command) ||
		   h11read(in, frame+4, H11Data) != H11Data ||
		   h11read(in, status, H11Status) != H11Status || !h11same(m))
			return 0;
		if(!status[12])
			return 1;
		if(memcmp(status, "USBS", 4) || memcmp(status+4, frame, 4) ||
		   status[8] != H11Data || status[9] || status[10] || status[11] || status[12] != 1)
			return 0;
	}
	return 0;
}

int
h11measure(H11Match *m, H11Capacity *result)
{
	unsigned char frame[H11Frame];
	int in, out, ok;

	in = h11open(m->id, m->in, 0);
	if(in < 0)
		return 0;
	out = h11open(m->id, m->out, 1);
	ok = out >= 0 && exchange(m, in, out, frame);
	if(out >= 0 && !h8close(out))
		ok = 0;
	if(!h8close(in))
		ok = 0;
	return ok && interpret(frame, result) && h11same(m);
}

int
h11capacity(H11Match *m, int scan, int n, char **args)
{
	H11Capacity result;

	if(n || (scan && args))
		return 0;
	if(scan){
		print("H11_BULK in=%d out=%d lun=0 metadata-only=yes\n", m->in, m->out);
		return 1;
	}
	if(!h11measure(m, &result))
		return 0;
	capacity(result.block, result.bytes);
	return 1;
}
