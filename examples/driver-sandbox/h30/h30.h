/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H30_H
#define RYZOVA_H30_H
#include "../h29/h29.h"

enum { H30Depth = 32 };

void h30start(int, long long);
void h30sample(long long, char*);
void h30frame(int, int, int);
void h30port(char*, H29Frame*, int, H29Frame*, int);
int h30query(char*);
#endif
