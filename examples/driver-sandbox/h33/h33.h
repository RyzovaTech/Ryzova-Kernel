/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H33_H
#define RYZOVA_H33_H
#include "../h32/h32.h"

int h33coords(char*, int*, int*);
int h33guide(char*, H29Frame*, char*, int);
int h31skipped(void);
char *h32current(int, int*, int*, char**);
#endif
