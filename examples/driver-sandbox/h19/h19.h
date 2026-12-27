/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H19_H
#define RYZOVA_H19_H
#include "../h18/h18.h"
#include "../h15/h15.h"

int h19manage(int, char**);
#ifdef H22_RUNTIME
int h22vacant(int, int);
#endif
#endif
