/* SPDX-License-Identifier: GPL-3.0-only */
#include "h12.h"

/* Accept exactly the expected command, successful with zero residue. */
int
h12valid(unsigned char *hdr, unsigned char *status)
{
	int i, n;

	if(!hdr || !status || status[0] != 'U' || status[1] != 'S' ||
	   status[2] != 'B' || status[3] != 'S')
		return 0;
	n = hdr[4] | (hdr[5]<<8);
	if(!n || n > H12Max || n%512)
		return 0;
	for(i = 0; i < 4; i++)
		if(status[4+i] != hdr[i])
			return 0;
	for(i = 8; i < H11Status; i++)
		if(status[i])
			return 0;
	return n;
}
