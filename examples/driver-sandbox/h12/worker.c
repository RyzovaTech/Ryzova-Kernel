/* SPDX-License-Identifier: GPL-3.0-only */
/* No device or registry code in the native block worker. */
#include "h12.h"

#ifdef H12_HOST_TEST
int h11worker(unsigned);
#else
int fault;
#endif

int
h2worker(unsigned kind)
{
	unsigned char hdr[H12Header], status[H11Status], data[H12Max], row[2*H12Row];
	char *hex = "0123456789abcdef";
	int i, j, n;

#ifdef H12_HOST_TEST
	if(kind == H11Disk)
		return h11worker(kind);
#endif
	if(kind != H12Read || !h2isolate() ||
	   !h2send(0, (unsigned char*)"h12ok", H2Ready) ||
	   !h2recv(0, hdr, sizeof hdr) || !h2recv(0, status, sizeof status) ||
	   !(n = h12valid(hdr, status)) || !h2recv(0, data, n))
		return 0;
#ifdef H12_HOST_TEST
	if(fault == Fexit)
		return 0;
	if(fault == Fvalue)
		data[n-1] ^= 1;
#endif
	for(i = 0; i < n; i += H12Row){
		for(j = 0; j < H12Row; j++){
			row[2*j] = hex[data[i+j]>>4];
			row[2*j+1] = hex[data[i+j]&15];
		}
		if(!h2send(0, row, sizeof row))
			return 0;
	}
	return 1;
}
