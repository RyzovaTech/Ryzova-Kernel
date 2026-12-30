/* SPDX-License-Identifier: GPL-3.0-only */
/* Test real H31 windows and follow-up with deterministic sample times. */
#include <assert.h>
#include "../follow.c"

static H29Frame frame;

int
h6address(char *s)
{
	(void)s;
	assert(0);
	return 0;
}

char*
h28reason(H27Device *d, H4Registry *r, int i)
{
	(void)d;
	(void)r;
	(void)i;
	assert(0);
	return 0;
}

static void
step(long long stamp, int removed, char *expected)
{
	h31sample(stamp, 0);
	if(removed)
		h31port(1, 1, "detached", 0);
	frame.count = !removed;
	assert(h31flush() && h32flush(&frame));
	if(expected)
		assert(live->count == 1 && !strcmp(live->items[0].state, expected));
	else
		assert(!live->count);
}

int
main(void)
{
	int i;
	long long t;

	h31start();
	frame.loc[0].hub = frame.loc[0].port = 1;
	step(0, 1, 0);
	step(1, 1, 0);
	step(2, 1, "vacant");
	step(3, 0, "settling");
	step(3003, 0, "settling");
	step(5002, 0, "settling");
	step(5003, 0, "steady");
	step(8004, 0, "settling");
	step(10504, 0, "settling");
	step(13004, 0, "steady");
	step(59999, 0, "settling");
	step(60000, 1, "vacant");
	assert(kept == 1 && !strcmp(recent[0].ended, "expired"));
	step(59999, 0, 0);
	assert(kept == 2 && !strcmp(recent[1].ended, "clock"));

	h31start();
	assert(!kept && !overwritten && !live->count);
	t = 3000000000LL;
	for(i = 0; i < H31Tracks; i++){
		step(t, 0, 0);
		h31sample(t, 0);
		h31port(1, i+1, "detached", 0);
		assert(h31flush() && h32flush(&frame));
	}
	for(i = 0; i < 2; i++){
		int j;

		h31sample(++t, 0);
		for(j = 1; j <= H31Tracks; j++)
			h31port(1, j, "detached", 0);
		frame.count = 0;
		assert(h31flush() && h32flush(&frame));
	}
	assert(live->count == H31Tracks);
	h31sample(++t, "registry");
	assert(h31flush() && h32flush(0));
	assert(!live->count && kept == Keep && overwritten == H31Tracks-Keep);
	assert(recent[first].port == H31Tracks-Keep+1 && !strcmp(recent[first].ended, "scan-gap"));
	assert(h32query("follow"));
	return 0;
}
