/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H9_H
#define RYZOVA_H9_H
#include "../h8/h8.h"

enum { H9Line = 640, H9Ticket = 64, H9Attempts = 3 };

int h9parse(H8Device*, int, unsigned char*, int, unsigned char*, int, int);
int h9location(char*, int*, int*, int*);
int h9match(char*, int, int, int);
int h9find(int, int);
int h9here(int, int, int);
int h9input(char*, int);
void h9ticket(char*, int);
#endif
