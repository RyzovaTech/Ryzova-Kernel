/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H35_H
#define RYZOVA_H35_H
#include "../h19/h19.h"

/* Snapshot of kernel control metadata only. IDs never confer authority. */
typedef struct H35Port H35Port;
typedef struct H35Frame H35Frame;
struct H35Port {
	int id, hub, port, physical, address, busy;
};
struct H35Frame {
	int count;
	int roots[128];
	H35Port row[H15MaxUsb];
};

int h35sample(H35Frame*);
int h35watch(void);
#endif
