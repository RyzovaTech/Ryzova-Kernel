/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#define showcap(c) print("H12_SIZE block=%ud bytes=%llud\n", (c).block, (c).bytes)
#define showread(g,l,c,n) print("H12_DATA generation=%d lba=%ud count=%ud bytes=%d\n", g,l,c,n)
#else
#include <stdio.h>
#include <string.h>
#define print printf
#define showcap(c) printf("H12_SIZE block=%u bytes=%llu\n", (c).block, (c).bytes)
#define showread(g,l,c,n) printf("H12_DATA generation=%d lba=%u count=%u bytes=%d\n", g,l,c,n)
#endif
#include "h12.h"

int
h12current(H12Port *p)
{
	return h9here(p->match.id, p->hub, p->port) && h11same(&p->match);
}

/* Only one READ(10) per explicit request. The preceding capacity check
 * bounds both the last LBA and the transfer size. No raw command input. */
static int
transfer(H12Port *p, unsigned lba, unsigned count, int n,
	unsigned char *hdr, unsigned char *status, unsigned char *data)
{
	unsigned char cmd[H11Command];
	int in, out, ok, i;

	h11command(cmd, h11tag());
	cmd[8] = n;
	cmd[9] = n>>8;
	cmd[15] = 0x28;
	for(i = 0; i < 4; i++)
		cmd[17+i] = lba>>(24-8*i);
	cmd[23] = count;
	memcpy(hdr, cmd+4, H12Header);
	in = h11open(p->match.id, p->match.in, 0);
	if(in < 0)
		return 0;
	out = h11open(p->match.id, p->match.out, 1);
	ok = out >= 0 && h12current(p) && h11send(out, cmd, sizeof cmd) &&
		h11read(in, data, n) == n && h11read(in, status, H11Status) == H11Status &&
		h12valid(hdr, status) == n && h12current(p);
	if(out >= 0 && !h8close(out))
		ok = 0;
	if(!h8close(in))
		ok = 0;
	return ok;
}

#ifdef H13_RUNTIME
/* One sector per request from the filesystem worker. */
int
h12sector(H12Port *p, unsigned blocks, unsigned lba, unsigned char *data)
{
	unsigned char hdr[H12Header], status[H11Status];

	return lba < blocks && h12current(p) && transfer(p, lba, 1, 512, hdr, status, data);
}
#endif

static int
render(unsigned char *hdr, unsigned char *status, unsigned char *data, int n, char *out)
{
	unsigned char ready[H2Ready];
	char check[2*H12Row+1];
	int fd, pid, ok, i;

	pid = h2start(H12Read, &fd);
	if(pid <= 0)
		return 0;
	ok = h2recv(fd, ready, H2Ready) && !memcmp(ready, "h12ok", H2Ready) &&
		h2send(fd, hdr, H12Header) && h2send(fd, status, H11Status) &&
		h2send(fd, data, n) && h2recv(fd, (unsigned char*)out, 2*n);
	if(!h2stop(pid, fd) || !ok)
		return 0;
	for(i = 0; i < n; i += H12Row){
		h7hex(check, data+i, H12Row);
		if(memcmp(out+2*i, check, 2*H12Row))
			return 0;
	}
	return 1;
}

int
h12request(H12Port *p, int sizeonly, unsigned lba, unsigned count)
{
	H11Capacity cap;
	unsigned char hdr[H12Header], status[H11Status], data[H12Max];
	char hex[2*H12Max+1];
	unsigned long long blocks;
	int i, n;

	if(!h12current(p) || !h11measure(&p->match, &cap) || !h12current(p))
		return 0;
	if(sizeonly){
		showcap(cap);
		return 1;
	}
	blocks = cap.bytes/cap.block;
	if((cap.block != 512 && cap.block != 4096) || !count || count > H12Max/cap.block ||
	   lba >= blocks || count > blocks-lba){
		print("H12_DENIED range or sector size\n");
		return 1;
	}
	n = count*cap.block;
	if(!transfer(p, lba, count, n, hdr, status, data) ||
	   !render(hdr, status, data, n, hex) || !h12current(p))
		return 0;
	/* Only validated hex reaches the terminal, after the complete read. */
	hex[2*n] = 0;
	showread(p->generation, lba, count, n);
	for(i = 0; i < n; i += H12Row)
		print("H12_HEX %.*s\n", 2*H12Row, hex+2*i);
	print("H12_END generation=%d\n", p->generation);
	return 1;
}
