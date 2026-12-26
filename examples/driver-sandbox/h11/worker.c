/* SPDX-License-Identifier: GPL-3.0-only */
/* Capacity decoder. No USB adapter or filesystem driver is linked. */
#include "h11.h"

int fault;

int
h2worker(unsigned kind)
{
	unsigned char f[H11Frame], reply[H11Reply];
	H11Capacity c;
	int i;

	if(kind != H11Disk || !h2isolate() ||
	   !h2send(0, (unsigned char*)"h11ok", H2Ready) || !h2recv(0, f, sizeof f) ||
	   !h11decode(f, sizeof f, &c))
		return 0;
	for(i = 0; i < 8; i++)
		reply[i] = c.bytes>>(8*i);
	for(i = 0; i < 4; i++)
		reply[8+i] = c.block>>(8*i);
#ifdef H11_HOST_TEST
	if(fault == Fexit)
		return 0;
	if(fault == Fvalue)
		reply[0] ^= 1;
#endif
	return h2send(0, reply, sizeof reply);
}
