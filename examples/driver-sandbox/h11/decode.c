/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#endif
#include "m1class.h"
#include "h11.h"

static unsigned
big(unsigned char *s)
{
	return ((unsigned)s[0]<<24) | (s[1]<<16) | (s[2]<<8) | s[3];
}

/* One fixed frame. Expected little-endian tag, eight big-endian capacity
 * bytes and the complete USB mass storage command status wrapper. */
int
h11decode(unsigned char *f, int n, H11Capacity *out)
{
	unsigned char *status;
	unsigned last, block;

	if(!f || !out || n != H11Frame)
		return 0;
	status = f+4+H11Data;
	if(memcmp(status, "USBS", 4) || memcmp(status+4, f, 4) ||
	   status[8] || status[9] || status[10] || status[11] || status[12])
		return 0;
	last = big(f+4);
	block = big(f+8);
	/* The all-ones LBA requires a different command. Never infer a size. */
	if(last == 0xffffffffU || !m1diskcapacityvalid(last, block))
		return 0;
	out->bytes = ((unsigned long long)last+1)*block;
	out->block = block;
	return 1;
}

/* Independently check the worker's numerical result before publishing. */
int
h11answer(unsigned char *f, unsigned char *reply, H11Capacity *out)
{
	H11Capacity expected;
	int i;

	if(!reply || !out || !h11decode(f, H11Frame, &expected))
		return 0;
	for(i = 0; i < 8; i++)
		if(reply[i] != ((expected.bytes>>(8*i))&255))
			return 0;
	for(i = 0; i < 4; i++)
		if(reply[8+i] != ((expected.block>>(8*i))&255))
			return 0;
	*out = expected;
	return 1;
}
