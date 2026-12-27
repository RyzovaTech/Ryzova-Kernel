/* SPDX-License-Identifier: GPL-3.0-only */
/* One active SCSI transparent, bulk-only interface. No UAS, streams,
 * alternate settings, shared endpoint numbers or additional functions. */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#endif
#include "h11.h"
#include "m1class.h"

static int
word(unsigned char *p)
{
	return p[0] | (p[1]<<8);
}

int
h11storage(H11Probe *p, H11Match *m)
{
	unsigned char raw[1+H6Device+44], *d, *c, *e;
	int i, version, super, size, ep, in, out;

	if(!p || !m || p->id < 1 || p->id > 127)
		return 0;
	d = p->device;
	c = p->config;
	version = word(d+2);
	super = version >= 0x300;
	if(d[0] != H6Device || !m1usbdevdescvalid(d, H6Device) ||
	   version < 0x100 || version >= 0x400 || d[4] || d[5] || d[6] || d[17] != 1)
		return 0;
	if(p->length != (super ? 44 : 32) || c[0] != 9 || c[1] != 2 || word(c+2) != p->length ||
	   c[4] != 1 || !c[5] || c[5] != p->active || (c[7]&0x9f) != 0x80)
		return 0;
	if(c[9] != 9 || c[10] != 4 || c[11] || c[12] || c[13] != 2 ||
	   c[14] != 8 || c[15] != 6 || c[16] != 0x50)
		return 0;
	in = out = 0;
	for(i = 0; i < 2; i++){
		e = c+18+i*(super ? 13 : 7);
		ep = e[2]&15;
		size = word(e+4);
		if(e[0] != 7 || e[1] != 5 || !ep || (e[2]&0x70) || e[3] != 2 || e[6])
			return 0;
		if(super){
			if(size != 1024 || e[7] != 6 || e[8] != 48 || e[9] > 15 ||
			   e[10] || e[11] || e[12])
				return 0;
		}else if(size != 8 && size != 16 && size != 32 && size != 64 &&
		    !(version >= 0x200 && size == 512))
			return 0;
		if(e[2]&0x80)
			in = ep;
		else
			out = ep;
	}
	if(!in || !out || in == out)
		return 0;
	m->in = in;
	m->out = out;
	raw[0] = p->id;
	memcpy(raw+1, d, H6Device);
	memcpy(raw+1+H6Device, c, p->length);
	h7hex(m->token, raw, 1+H6Device+p->length);
	return 1;
}

/* The only outbound bulk message is a fixed, LUN-zero READ CAPACITY(10).
 * Only its correlation tag varies. No user bytes can select a CDB. */
void
h11command(unsigned char *cmd, unsigned tag)
{
	int i;

	memset(cmd, 0, H11Command);
	memcpy(cmd, "USBC", 4);
	for(i = 0; i < 4; i++)
		cmd[4+i] = tag>>(8*i);
	cmd[8] = H11Data;
	cmd[12] = 0x80;
	cmd[14] = 10;
	cmd[15] = 0x25;
}
