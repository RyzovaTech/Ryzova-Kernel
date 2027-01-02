/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H34_H
#define RYZOVA_H34_H
#include "../h19/h19.h"
#include "../h26/h26.h"

typedef struct H34Port H34Port;
typedef struct H34Result H34Result;
struct H34Port {
	int hub, port, group, busy, readok;
	H26Device device;
};
struct H34Result {
	int total, shown;
	H34Port rows[H15MaxUsb];
};

int h34sample(H34Result*, int, int, int);
int h34survey(int, char**);
#endif
