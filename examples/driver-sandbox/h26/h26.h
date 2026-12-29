/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H26_H
#define RYZOVA_H26_H
#include "../h11/h11.h"

typedef struct H26Interface H26Interface;
typedef struct H26Device H26Device;
struct H26Interface {
	int family, subclass, protocol;
	int in, out, bulk, interrupt, iso;
};
struct H26Device {
	int count;
	H26Interface iface[H8Max];
	char *candidate;
};

int h26parse(H11Probe*, H26Device*);
int h26snapshot(int, int, int, H26Device*, H11Probe*);
int h26read(int, int, int, H26Device*);
char *h26family(int);
int h26show(H26Device*, int, int, int, int);
#endif
