/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H32_H
#define RYZOVA_H32_H
#include "../h31/h31.h"

void h32start(void);
void h32sample(long long, char*);
void h32break(int, int, char*);
int h32mark(char*, int, int, int);
int h32flush(H29Frame*);
int h32query(char*);
#endif
