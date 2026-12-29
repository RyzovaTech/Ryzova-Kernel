/* SPDX-License-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H29_H
#define RYZOVA_H29_H
#include "../h19/h19.h"
#include "../h28/h28.h"

typedef struct H29Location H29Location;
typedef struct H29Frame H29Frame;
struct H29Location {
	int hub, port, physical, address;
};
/* Choices refer into this frame's registry. Always rotate by pointer. */
struct H29Frame {
	H4Registry registry;
	H27Device dev[H10Ports];
	H29Location loc[H10Ports];
	int count, groups[H10Ports], roots[128];
};

char *h29sample(H29Frame*, int);
int h29watch(int);
#endif
