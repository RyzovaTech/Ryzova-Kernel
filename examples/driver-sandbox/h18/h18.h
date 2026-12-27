/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H18_H
#define RYZOVA_H18_H
#include "../h17/h17.h"

/* Supervisor indices are zero based. Group numbers are one based. */
int h18ports(char*);
int h18root(int, char*, int);
int h18assign(int, char*, int, int);
void h18status(int);
int h18allow(int);
void h18lost(int);
void h18detach(int);
int h18begin(char*, int);
void h18done(int);
#ifdef H21_RUNTIME
int h21automatic(int, int);
#endif
int h18finished(void);
#ifdef H22_RUNTIME
int h22eligible(int, int);
int h22begin(int);
int h22replacement(void);
#endif

/* A child sends this control record before reporting an observed loss. */
int h18notify(void);
#endif
