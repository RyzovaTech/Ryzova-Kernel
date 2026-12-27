/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H17_H
#define RYZOVA_H17_H
#include "../h10/h10.h"

typedef struct H17Stream H17Stream;
struct H17Stream {
	char line[H9Line];
	int used, slot;
};
int h17print(char*, ...);
int h17receive(H17Stream*, int, int);
int h17route(char*);
int h17guard(int, char**);
#endif
