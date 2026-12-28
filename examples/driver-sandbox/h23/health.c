/* SPDX-License-Identifier: GPL-3.0-only */
/* The supervisor owns this journal for the lifetime of one guard.
 * No command text, device strings, grants or payloads are retained. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#include <unistd.h>
#endif
#include "h23.h"

typedef struct Entry Entry;
struct Entry {
	int sequence, slot, group, event;
};

static char *events[H23Events] = {
	"attach", "probe-failed", "usb-timeout", "abort", "review", "restored",
	"blocked", "success", "detach", "broker-lost", "replacement",
#ifdef H24_RUNTIME
	"isolate", "resume", "resume-refused",
#endif
#ifdef H25_RUNTIME
	"data-hold", "probe-hold",
#endif
	"automatic", "operator", "manual-limit", "repeat", "complete",
};
static int ports[H10Ports][H23Events];
static int groups[H10Ports+1][H23Events];
static char *binding[H10Ports];
static Entry entries[H23Depth];
static int next, retained, sequence, overwritten, saturated;

static void
increment(int *n)
{
	if(*n < H2MaxSerial)
		(*n)++;
	else
		saturated = 1;
}

static void
append(int slot, int group, int event)
{
	Entry *entry;

	if(retained == H23Depth)
		increment(&overwritten);
	else
		retained++;
	increment(&sequence);
	entry = entries+next;
	entry->sequence = sequence;
	entry->slot = slot;
	entry->group = group;
	entry->event = event;
	next = (next+1)%H23Depth;
}

/* Called only by brokers. One byte at a record boundary, never an ACK. */
int
h23send(int event)
{
	unsigned char code;

	if(event < H23Attach || event > H23Success)
		return 0;
	code = H23Wire+event;
	return write(0, &code, 1) == 1;
}

void
h23port(int i, int event)
{
	if(i < 0 || i >= H10Ports || event < H23Attach || event >= H23Auto)
		return;
	increment(&ports[i][event]);
	switch(event){
	case H23Success:
		/* Keep normal data throughput from evicting diagnostic events. */
		break;
	case H23Attach:
		binding[i] = "attached";
		break;
	case H23Detach:
	case H23Replace:
		binding[i] = "waiting";
		break;
	case H23Block:
		binding[i] = "blocked";
		break;
	case H23Loss:
		binding[i] = "unknown";
		break;
	}
	if(event != H23Success)
		append(i+1, h23groupof(i), event);
#ifdef H25_RUNTIME
	event = h25observe(i, event);
	if(event){
		increment(&ports[i][event]);
		append(i+1, h23groupof(i), event);
	}
#endif
}

void
h23group(int group, int event)
{
	if(group < 1 || group > H10Ports || event < H23Auto || event >= H23Events)
		return;
	increment(&groups[group][event]);
	append(0, group, event);
}

static void
health(int slot, int count)
{
	int i, hub, port, g, seen, *c;
	char *state;
#ifdef H25_RUNTIME
	int data, probes;
	char *reason;
#endif

	seen = 0;
	for(i = 0; i < count; i++){
		if(slot && i+1 != slot)
			continue;
		g = h23groupof(i);
		seen |= 1<<g;
		c = ports[i];
		state = h23location(i, &hub, &port);
#ifdef H25_RUNTIME
		reason = h25reason(i, &data, &probes);
#endif
		h10print("H23_PORT slot=%d group=%d hub=%d port=%d broker=%s binding=%s "
			"attaches=%d probes_failed=%d timeouts=%d aborts=%d reviews=%d restored=%d "
			"blocks=%d successes=%d disconnects=%d losses=%d replacements=%d"
#ifdef H24_RUNTIME
			" isolation=%s isolations=%d resumes=%d refused=%d"
#endif
#ifdef H25_RUNTIME
			" reason=%s data_streak=%d probe_streak=%d data_holds=%d probe_holds=%d"
#endif
			"\n",
			i+1, g, hub, port, state, binding[i] ? binding[i] : "waiting",
			c[H23Attach], c[H23Probe], c[H23Timeout], c[H23Abort], c[H23Review],
			c[H23Restored], c[H23Block], c[H23Success], c[H23Detach],
			c[H23Loss], c[H23Replace]
#ifdef H24_RUNTIME
			, h24isolation(i), c[H24Isolate], c[H24Resume], c[H24Refused]
#endif
#ifdef H25_RUNTIME
			, reason, data, probes, c[H25DataHold], c[H25ProbeHold]
#endif
			);
	}
	for(g = 1; g <= H10Ports; g++){
		if(!(seen & (1<<g)))
			continue;
		c = groups[g];
		h10print("H23_GROUP group=%d state=%s automatic=%d operator=%d limits=%d "
			"repeats=%d completed=%d\n", g, h23state(g), c[H23Auto],
			c[H23Operator], c[H23Limit], c[H23Repeat], c[H23Complete]);
	}
}

static void
history(int slot)
{
	int i, group;
	Entry *entry;

	group = slot ? h23groupof(slot-1) : 0;
	for(i = 0; i < retained; i++){
		entry = entries+(next+H23Depth-retained+i)%H23Depth;
		if(slot && entry->slot != slot && (entry->slot || entry->group != group))
			continue;
		h10print("H23_EVENT seq=%d slot=%d group=%d event=%s\n",
			entry->sequence, entry->slot, entry->group, events[entry->event]);
	}
}

/* Exact syntax only. These queries cannot dispatch to a broker. */
int
h23command(char *s, int count)
{
	char *verb, *arg;
	int slot;

	if(!strncmp(s, "health", 6))
		verb = "health";
	else if(!strncmp(s, "history", 7))
		verb = "history";
	else
		return 0;
	arg = s+strlen(verb);
	slot = 0;
	if(*arg){
		if(*arg != ' ' || arg[1] < '1' || arg[1] > '0'+count || arg[2]){
			h10print("DENIED use %s [SLOT]\n", verb);
			return 1;
		}
		slot = arg[1]-'0';
	}
	if(!strcmp(verb, "health"))
		health(slot, count);
	else
		history(slot);
	h10print("H23_END query=%s slot=%d retained=%d overwritten=%d saturated=%d\n",
		verb, slot, retained, overwritten, saturated);
	return 1;
}
