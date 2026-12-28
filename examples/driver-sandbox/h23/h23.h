/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef RYZOVA_H23_H
#define RYZOVA_H23_H
#include "../h18/h18.h"

/* Only the first range may cross the private broker channel. Supervisor
 * events and slot/group identity never come from broker report text. */
enum {
	H23Attach, H23Probe, H23Timeout, H23Abort, H23Review, H23Restored,
	H23Block, H23Success,
	H23Detach, H23Loss, H23Replace,
#ifdef H24_RUNTIME
	H24Isolate, H24Resume, H24Refused,
#endif
#ifdef H25_RUNTIME
	H25DataHold, H25ProbeHold,
#endif
	H23Auto, H23Operator, H23Limit, H23Repeat, H23Complete,
	H23Events,
	H23Wire = 128,
	H23Depth = 32,
};

int h23send(int);
void h23port(int, int);
void h23group(int, int);
int h23command(char*, int);

/* Read-only supervisor views. Port indexes are zero based. */
char *h23location(int, int*, int*);
int h23groupof(int);
char *h23state(int);
#ifdef H24_RUNTIME
/* Distinct from an ordinary outstanding command (1) and from the
 * stream's normal ACK (1) and output-only return (2). */
enum { H24Await = 2, H24Confirmed = 3 };
char *h24isolation(int);
#endif
#ifdef H25_RUNTIME
int h25hold(int);
int h25observe(int, int);
char *h25reason(int, int*, int*);
#endif
#endif
