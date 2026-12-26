/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H13_H
#define RYZOVA_H13_H
#include "../h12/h12.h"

enum {
	H13FS = 5,
	H13Sector = 512,
	H13Budget = 64,
	H13Entries = 64,
	H13Depth = 4,
	H13Name = 13,
	H13Path = H13Depth*H13Name+1,
	H13Row = H13Name+5,
	H13List = 1, H13Cat, H13Hex,
	H13Meta = 10, H13Data, H13Directory, H13File, H13Deny,
	H14Parts = 20, H14Slots = 4,
	/* Operation, block count, hidden sectors, FAT width, path. */
	H14PathOffset = 10,
	H13Args = H14PathOffset+H13Path,
};
typedef unsigned char H13Byte;
typedef struct H14Slice H14Slice;
struct H14Slice {
	unsigned base, blocks;
	int type, bits;
};
int h14table(H13Byte*, unsigned, H14Slice*);
void h14show(H14Slice*, int);
unsigned h13get(H13Byte*);
void h13put(H13Byte*, unsigned);
int h13name(char*);
int h13path(char*, char*);
int h13op(char*);
int h13request(H12Port*, int, int, char*);
int h13parse(int, char*, H14Slice*, H13Byte*, unsigned*);
int h13fetch(int, unsigned, H13Byte*);
#endif
