/* SPDX-License-Identifier: GPL-3.0-only */
/* Supervisor-only state, indexed by planned port. Count operation
 * outcomes, never the individual symptoms of one failed operation. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#endif
#include "../h23/h23.h"

enum { DataLimit = 2, ProbeLimit = H9Attempts };

typedef struct Faults Faults;
struct Faults {
	int data, probes;
	char *reason;
};
static Faults faults[H10Ports];

char*
h25reason(int i, int *data, int *probes)
{
	Faults *f;

	f = faults+i;
	*data = f->data;
	*probes = f->probes;
	return f->reason ? f->reason : "none";
}

/* Return the additional journal event only on a new automatic hold.
 * h23port has validated the channel index. A reconnect, group review
 * or new broker must not erase a history of failed data operations. */
int
h25observe(int i, int event)
{
	Faults *f;
	int limit, action;
	char *reason;

	f = faults+i;
	switch(event){
	case H23Abort:
		if(f->data == DataLimit || ++f->data < DataLimit)
			return 0;
		limit = DataLimit;
		action = H25DataHold;
		reason = "data";
		break;
	case H23Probe:
		if(f->probes == ProbeLimit || ++f->probes < ProbeLimit)
			return 0;
		limit = ProbeLimit;
		action = H25ProbeHold;
		reason = "probe";
		break;
	case H23Success:
		f->data = 0;
		return 0;
	case H23Attach:
		f->probes = 0;
		return 0;
	case H24Isolate:
		if(!f->reason)
			f->reason = "operator";
		return 0;
	case H24Resume:
		/* Only the supervisor emits this after positive confirmation. */
		memset(f, 0, sizeof *f);
		return 0;
	default:
		return 0;
	}
	if(!h25hold(i))
		return 0;
	f->reason = reason;
	h10print("H25_ISOLATED slot=%d reason=%s failures=%d\n", i+1, reason, limit);
	return action;
}
