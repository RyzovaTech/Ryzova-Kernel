/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H20_H
#define RYZOVA_H20_H
#include "../h16/h16.h"

typedef struct H20Profile H20Profile;
typedef struct H20Set H20Set;
struct H20Profile {
	char *name, *module, *approval;
};

/* One entry per reviewed interface. The profile table and the broker's
 * locked registry both outlive this attachment. */
struct H20Set {
	H20Profile *profile[H8Max];
	H4Package *package[H8Max];
};

H4Package *h20pick(Rzdevkey*);
H20Profile *h20profile(H4Package*, Rzdevkey*);
H20Profile *h20capacity(void);
int h20identify(H20Set*, H11Probe*, H11Match*, H8Review*);
int h20show(H20Set*, int, H16Request*);
int h20prepare(H20Set*, H16Driver*, H8Review*, H16Request*, int, char**);
#endif
