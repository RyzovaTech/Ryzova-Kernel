/* SPDX-License-Identifier: GPL-3.0-only */
/* Exercise private framing with the real receiver and journal. Including
 * the journal here lets this test reach the counter ceiling directly. */
#include <assert.h>
#include <stdio.h>
#include <stdarg.h>
#include "../health.c"

#ifdef H25_RUNTIME
#include "../../h25/policy.c"
static int held;

int
h25hold(int i)
{
	assert(i == 1);
	if(held)
		return 0;
	held = 1;
	return 1;
}
#endif

#ifdef H24_RUNTIME
char*
h24isolation(int i)
{
	assert(i == 1);
	return "held";
}
#endif

int
h10slot(void)
{
	return 2;
}

void
h10print(char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
}

int
h23groupof(int i)
{
	assert(i == 1);
	return 1;
}

char*
h23state(int group)
{
	assert(group == 1);
	return "open";
}

char*
h23location(int i, int *hub, int *port)
{
	assert(i == 1);
	*hub = 1;
	*port = 2;
	return "idle";
}

void
h18detach(int i)
{
	h23port(i, H23Detach);
}

static int
feed(H17Stream *s, char *text, int busy)
{
	int channel[2], r, n;

	n = strlen(text);
	assert(pipe(channel) == 0);
	assert(write(channel[1], text, n) == n);
	close(channel[1]);
	r = h17receive(s, channel[0], busy);
	close(channel[0]);
	return r;
}

int
main(void)
{
	H17Stream s = {{0}, 0, 2};
	int i;
	char code[2] = {0, 0};

	assert(!h23send(H23Loss) && !h23send(-1));
#ifdef H24_RUNTIME
	assert(!h23send(H24Resume));
	assert(feed(&s, "=", 0) == -1 && feed(&s, "=", 1) == -1);
	assert(feed(&s, "==", H24Await) == -1);
	assert(feed(&s, "+=", H24Await) == -1 && feed(&s, "=+", H24Await) == -1);
	assert(feed(&s, "H18[2] H24_RESUMED slot=", H24Await) == 2);
	assert(feed(&s, "2 ===\n", H24Await) == 2);
	assert(feed(&s, "+", H24Await) == 1);
	assert(feed(&s, "H18[2] state=ready\n=", H24Await) == H24Confirmed);
	assert(!retained);
	puts("PASS H24 private review acknowledgement");
#endif
	assert(feed(&s, "H18[2] H2_USB_", 0) == 2);
	assert(feed(&s, "TIMEOUT!+\n", 0) == 2);
	assert(!retained);
	assert(feed(&s, "\200\202+!", 1) == 1);
	assert(retained == 3 && ports[1][H23Timeout] == 1);
	assert(entries[0].slot == 2 && entries[2].event == H23Detach);
	assert(feed(&s, "\207", 0) == 2 && ports[1][H23Success] == 1);
	assert(retained == 3);
	assert(feed(&s, "+", 0) == -1 && feed(&s, "++", 1) == -1);
	for(i = H23Wire+H23Detach; i <= 255; i++){
		code[0] = i;
		assert(feed(&s, code, 1) == -1);
	}
	assert(feed(&s, "H18[2] partial\202", 1) == -1);
	assert(retained == 3 && ports[1][H23Timeout] == 1);
	h23port(-1, H23Attach);
	h23port(1, H23Complete);
	h23group(1, H23Success);
	h23group(0, H23Limit);
	assert(retained == 3);
	while(retained < H23Depth)
		h23port(1, H23Probe);
	sequence = overwritten = ports[1][H23Probe] = H2MaxSerial-1;
	h23port(1, H23Probe);
	assert(!saturated);
	h23port(1, H23Probe);
	assert(saturated && retained == H23Depth && overwritten == H2MaxSerial);
	assert(sequence == H2MaxSerial && ports[1][H23Probe] == H2MaxSerial);
	assert(h23command("health 2", 2));
#ifdef H25_RUNTIME
	assert(held && ports[1][H25ProbeHold] == 1 && faults[1].probes == H9Attempts);
	held = 0;
	h23port(1, H24Resume);
	assert(!h23send(H25DataHold) && !h23send(H25ProbeHold));
	memset(&s, 0, sizeof s);
	s.slot = 2;
	assert(feed(&s, "H18[2] H16_ABORT slot=2\n", 1) == 2);
	assert(feed(&s, "\202\202\204\205\206+", 1) == 1);
	assert(!held && !faults[1].data && !faults[1].probes);
	assert(feed(&s, "\203", 1) == 2 && faults[1].data == 1 && !held);
	assert(feed(&s, "\207+", 1) == 1 && !faults[1].data);
	assert(feed(&s, "\203+", 1) == 1 && !held);
	assert(feed(&s, "\203", 1) == 2 && held);
	assert(feed(&s, "\203+", 1) == 1 && faults[1].data == DataLimit);
	assert(ports[1][H25DataHold] == 1 && !faults[0].data);
	puts("PASS H25 operation accounting and private channel scope");
#endif
	return 0;
}
