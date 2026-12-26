/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H11_H
#define RYZOVA_H11_H
#include "../h9/h9.h"

enum {
	H11Disk = 3,
	H11Command = 31,
	H11Status = 13,
	H11Data = 8,
	H11Frame = 4+H11Data+H11Status,
	H11Reply = 12,
};

typedef struct H11Probe H11Probe;
typedef struct H11Match H11Match;
typedef struct H11Driver H11Driver;
typedef struct H11Capacity H11Capacity;
struct H11Probe {
	int id, length;
	unsigned char device[H6Device+1], config[H8Config+1], active;
};
struct H11Match {
	H11Driver *driver;
	int id, in, out;
	char token[H8Token];
};
struct H11Driver {
	char *name;
	int (*probe)(H11Probe*, H11Match*);
	int (*request)(H11Match*, int, int, char**);
};
struct H11Capacity {
	unsigned block;
	unsigned long long bytes;
};

int h11match(H11Probe*, H11Match*);
int h11storage(H11Probe*, H11Match*);
int h11same(H11Match*);
int h11measure(H11Match*, H11Capacity*);
int h11capacity(H11Match*, int, int, char**);
void h11command(unsigned char*, unsigned);
int h11decode(unsigned char*, int, H11Capacity*);
int h11answer(unsigned char*, unsigned char*, H11Capacity*);

/* Transport supplied by the broker only. */
int h11snapshot(H11Probe*);
int h11open(int, int, int);
int h11read(int, unsigned char*, int);
int h11send(int, unsigned char*, int);
unsigned h11tag(void);
#endif
