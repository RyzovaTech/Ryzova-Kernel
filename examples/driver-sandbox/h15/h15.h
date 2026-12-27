/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H15_H
#define RYZOVA_H15_H
#include "../h11/h11.h"

enum { H15Usb = 1, H15Pci, H15MaxUsb = 32, H15MaxPci = 64, H15Line = 512 };

int h15command(int, char**);
/* Platform adapter enumerates canonical control names only. */
int h15walk(int);
int h15key(int, char*);
int h15record(int, int, char*);
#endif
