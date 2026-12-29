/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H27_H
#define RYZOVA_H27_H
#include "../h20/h20.h"
#include "../h26/h26.h"

typedef struct H27Choice H27Choice;
typedef struct H27Device H27Device;
struct H27Choice {
	char *profile, *package, *capability, *reason;
	H4Package *source;
};
struct H27Device {
	H26Device inventory;
	H11Probe probe;
	int matched;
	H27Choice iface[H8Max];
};

int h27read(H4Registry*, int, int, int, H27Device*);
int h27show(H27Device*, int, int, int, int);
#endif
