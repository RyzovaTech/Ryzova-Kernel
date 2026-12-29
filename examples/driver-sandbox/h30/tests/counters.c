/* SPDX-License-Identifier: GPL-3.0-only */
/* Seed the bounded counters directly. These cases never inspect a port. */
#include <assert.h>
#include "../history.c"

char*
h28reason(H27Device *dev, H4Registry *packages, int i)
{
	(void)dev;
	(void)packages;
	(void)i;
	assert(0);
	return 0;
}

int
h6address(char *s)
{
	(void)s;
	assert(0);
	return 0;
}

int
main(void)
{
	int i;

	h30start(0, 100);
	for(i = 0; i < H30Depth; i++)
		append("initial", "start");
	logbook.seq = logbook.overwritten = H2MaxSerial-1;
	logbook.samples = logbook.failures = logbook.registry = H2MaxSerial;
	h30sample(3000000100LL, "registry");
	assert(logbook.ms == 3000000000LL);
	assert(logbook.samples == H2MaxSerial && logbook.failures == H2MaxSerial);
	assert(logbook.registry == H2MaxSerial && logbook.pauses == 1);
	h30sample(70, "registry");
	assert(logbook.adjusted && logbook.ms == 3000000000LL);
	assert(logbook.streak == 2 && logbook.longest == 2);
	h30sample(3000000101LL, "roots");
	assert(logbook.next == 2 && logbook.retained == H30Depth);
	assert(logbook.seq == H2MaxSerial && logbook.overwritten == H2MaxSerial && logbook.saturated);
	assert(logbook.entries[1].ms == 3000000001LL && logbook.pauses == 1);
	assert(h30query("health") == 1);
	h30start(1, 0);
	assert(!logbook.retained && !logbook.saturated && !logbook.adjusted && !logbook.paused);
	assert(!logbook.entries[0].seq && !logbook.seq && !logbook.ms && !logbook.samples);
	return 0;
}
