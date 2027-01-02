/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H31_H
#define RYZOVA_H31_H
#include "../h30/h30.h"

enum { H31Window = 60000, H31Threshold = 3, H31Tracks = 32 };

void h31start(void);
void h31sample(long long, char*);
void h31boundary(void);
void h31port(int, int, char*, int);
int h31flush(void);
int h31query(char*);
#endif
