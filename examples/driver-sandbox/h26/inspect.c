/* SPDX-License-Identifier: GPL-3.0-only */
/* Control-only discovery. An interface class describes the advertised
 * function. Only the existing H11 matcher can name a driver candidate. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define snprint snprintf
#endif
#include "h26.h"
#include "m1class.h"

static int
word(unsigned char *p)
{
	return p[0] | p[1]<<8;
}

/* Accept one active configuration, default settings only. Count endpoint
 * addresses by direction. Never treat a class descriptor as an endpoint. */
int
h26parse(H11Probe *p, H26Device *out)
{
	H26Device dev;
	H26Interface *f;
	H11Match match;
	unsigned char *d, *c, *b;
	int off, n, num, need, ep, kind, size, seen, used[2], dir;

	if(!p || !out || p->id < 1 || p->id > 127 || p->length < 9 || p->length > H8Config)
		return 0;
	d = p->device;
	c = p->config;
	if(d[0] != H6Device || !m1usbdevdescvalid(d, H6Device) ||
	   word(d+2) < 0x100 || word(d+2) >= 0x400 || d[17] != 1 ||
	   c[0] != 9 || c[1] != 2 || word(c+2) != p->length ||
	   !c[4] || c[4] > H8Max || !c[5] || c[5] != p->active || (c[7]&0x9f) != 0x80)
		return 0;
	memset(&dev, 0, sizeof dev);
	dev.count = c[4];
	seen = need = used[0] = used[1] = 0;
	f = 0;
	for(off = 9; off < p->length; off += n){
		b = c+off;
		n = b[0];
		if(n < 2 || n > p->length-off)
			return 0;
		switch(b[1]){
		case 4:
			if(n != 9 || need || b[2] >= dev.count || b[3] || b[4] > 30)
				return 0;
			num = b[2];
			if(seen & (1<<num))
				return 0;
			seen |= 1<<num;
			need = b[4];
			f = dev.iface+num;
			f->family = b[5];
			f->subclass = b[6];
			f->protocol = b[7];
			break;
		case 5:
			if(!f || !need || n < 7 || (b[2]&0x70))
				return 0;
			dir = b[2]>>7;
			ep = b[2]&15;
			kind = b[3]&3;
			size = word(b+4)&0x7ff;
			if(!ep || (used[dir] & (1<<ep)) || !kind || !size || size > 1024)
				return 0;
			used[dir] |= 1<<ep;
			need--;
			if(dir)
				f->in++;
			else
				f->out++;
			if(kind == 1)
				f->iso++;
			else if(kind == 2)
				f->bulk++;
			else
				f->interrupt++;
			break;
		default:
			/* Skip bounded extensions such as HID and SuperSpeed
			 * companions without interpreting their payloads. */
			if(b[1] < 9)
				return 0;
			break;
		}
	}
	if(need || seen != (1<<dev.count)-1)
		return 0;
	dev.candidate = h11match(p, &match) ? match.driver->name : "none";
	*out = dev;
	return 1;
}

int
h26snapshot(int id, int hub, int port, H26Device *out, H11Probe *sample)
{
	H11Probe a, b;
	int ok;

	memset(&a, 0, sizeof a);
	memset(&b, 0, sizeof b);
	ok = h8connect(id) && h9here(id, hub, port) &&
		h11snapshot(&a) && a.id == id && a.length >= 9 && a.length <= H8Config &&
		h11snapshot(&b) && b.id == id && a.length == b.length && a.active == b.active &&
		!memcmp(a.device, b.device, H6Device) && !memcmp(a.config, b.config, a.length) &&
		h9here(id, hub, port) && h26parse(&a, out);
	h8disconnect();
	if(ok && sample)
		*sample = a;
	return ok;
}

int
h26read(int id, int hub, int port, H26Device *out)
{
	return h26snapshot(id, hub, port, out, 0);
}

static char*
family(int code)
{
	switch(code){
	case 1: return "audio";
	case 2: return "communications";
	case 3: return "hid";
	case 7: return "printer";
	case 8: return "storage";
	case 10: return "cdc-data";
	case 11: return "smart-card";
	case 14: return "video";
	case 255: return "vendor";
	}
	return "other";
}

int
h26show(H26Device *dev, int slot, int group, int hub, int port)
{
	H26Interface *f;
	int i, n;
	char line[192];

	n = snprint(line, sizeof line, "H26_DEVICE slot=%d group=%d hub=%d port=%d interfaces=%d candidate=%s\n",
		slot, group, hub, port, dev->count, dev->candidate);
	if(n <= 0 || n >= (int)sizeof line || write(1, line, n) != n)
		return 0;
	for(i = 0; i < dev->count; i++){
		f = dev->iface+i;
		n = snprint(line, sizeof line, "H26_INTERFACE slot=%d interface=%d family=%s class=%d subclass=%d protocol=%d "
			"in=%d out=%d bulk=%d interrupt=%d iso=%d\n",
			slot, i, family(f->family), f->family, f->subclass, f->protocol,
			f->in, f->out, f->bulk, f->interrupt, f->iso);
		if(n <= 0 || n >= (int)sizeof line || write(1, line, n) != n)
			return 0;
	}
	return 1;
}
