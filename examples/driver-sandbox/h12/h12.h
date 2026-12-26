/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H12_H
#define RYZOVA_H12_H
#include "../h11/h11.h"

enum {
	H12Read = 4,
	H12Max = 4096,
	H12Header = 6, /* expected tag and little-endian data length */
	H12Row = 64,
};

typedef struct H12Port H12Port;
struct H12Port {
	int hub, port, generation;
	H11Match match;
	char ticket[H9Ticket];
};

int h12current(H12Port*);
#ifdef H13_RUNTIME
int h12sector(H12Port*, unsigned, unsigned, unsigned char*);
#endif
int h12watch(int, char**);
int h12request(H12Port*, int, unsigned, unsigned);
int h12valid(unsigned char*, unsigned char*);
#endif
