/* SPDX-License-Identifier: GPL-3.0-only */
/* Drive the real windows at exact boundaries without sleeping a minute. */
#include <assert.h>
#include "../reliability.c"

int
h6address(char *s)
{
	(void)s;
	assert(0);
	return 0;
}

static void
removeat(long long now)
{
	h31sample(now, 0);
	h31port(1, 1, "detached", 0);
	assert(h31flush());
}

int
main(void)
{
	int i;
	Window *w;

	h31start();
	w = &monitor.tracks[0].issue[Removed];
	removeat(0);
	removeat(1000);
	removeat(60000);
	assert(!monitor.issued && w->count == 2);
	removeat(60999);
	assert(monitor.issued == 1 && w->at[0] == 1000);
	removeat(60999);
	assert(monitor.issued == 1 && w->at[0] == 60000);
	h31sample(120000, 0);
	assert(w->count == 2);
	removeat(120001);
	assert(monitor.issued == 2);
	h31sample(120000, 0);
	assert(monitor.adjusted == 1 && !monitor.tracks[0].hub && monitor.issued == 2);

	h31start();
	h31sample(3000000000LL, 0);
	for(i = 1; i <= H31Tracks; i++)
		h31port(1, i, "changed", 0);
	h31port(2, 1, "detached", 0);
	assert(monitor.skipped == 1 && monitor.limit && h31flush());
	h31port(1, 1, "changed", 0);
	h31port(1, 1, "changed", 0);
	assert(h31flush() && monitor.issued == 1 && !monitor.limit);
	assert(h31query("alerts"));
	h31sample(3000060000LL, 0);
	assert(!monitor.tracks[0].hub);
	h31port(2, 1, "detached", 0);
	assert(monitor.skipped == 1 && monitor.tracks[0].hub == 2);
	monitor.issued = H2MaxSerial;
	h31port(2, 1, "detached", 0);
	h31port(2, 1, "detached", 0);
	assert(h31flush() && monitor.saturated && monitor.issued == H2MaxSerial);
	h31start();
	assert(!monitor.skipped && !monitor.issued && !monitor.saturated && !monitor.adjusted);
	h31sample(1, "registry");
	h31sample(2, "registry");
	h31sample(60001, "registry");
	assert(monitor.failure.count == 2);
	h31sample(60001, "registry");
	assert(h31flush() && monitor.issued == 1);
	h31sample(60001, "inventory");
	assert(monitor.failure.count == 1);
	h31sample(60001, 0);
	assert(!monitor.failure.count);
	return 0;
}
