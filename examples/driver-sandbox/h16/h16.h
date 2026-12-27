/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H16_H
#define RYZOVA_H16_H
#include "../h11/h11.h"

/* The broker owns this data, including all strings. No pointer into an
 * input line or a worker's address space survives a command. */
typedef struct H16Request H16Request;
typedef struct H16Result H16Result;
typedef struct H16Driver H16Driver;
struct H16Request {
	int iface;
	char package[H4Token], approval[H5Token];
	char *path;	/* fixed broker-owned module path */
};
struct H16Result {
	H11Capacity size;
	H2Event event;
};

/* Trusted adapters for reviewed H11 classes. Review and prepare must
 * never acquire a data endpoint. Execute returns a staged result. */
struct H16Driver {
	char *name, *operation;
	int (*review)(H11Match*, H8Review*);
	int (*prepare)(H8Review*, H16Request*, int, char**);
	int (*execute)(H11Match*, H8Review*, H16Request*, H16Result*);
	int (*publish)(int, H16Request*, H16Result*);
};
H16Driver *h16driver(H11Match*);
char *h16module(char*);
int h16inspect(H11Match*, H8Review*);
int h16sample(H8Review*, char**, H2Event*);

/* The serialized broker selects a private pinned control channel by
 * validated zero-based slot. Workers never receive these channels. */
void h16switch(int);
#endif
