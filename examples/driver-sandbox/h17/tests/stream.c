/* SPDX-License-Identifier: GPL-3.0-only */
/* Exercise fragmented and coalesced writes without scheduler timing. */
#include <assert.h>
#include <string.h>
#include <unistd.h>
#include "h17.h"

int
h10slot(void)
{
	return 2;
}

static int
feed(H17Stream *s, char *data, int busy)
{
	int p[2], n;

	assert(pipe(p) == 0);
	n = strlen(data);
	assert(write(p[1], data, n) == n);
	assert(close(p[1]) == 0);
	n = h17receive(s, p[0], busy);
	assert(close(p[0]) == 0);
	return n;
}

int
main(void)
{
	H17Stream s = {{0}, 0, 2};
	char full[H9Line+1];

	assert(feed(&s, "H17[2] par", 1) == 2);
	assert(feed(&s, "+tial\n+H17[", 1) == 1);
	assert(feed(&s, "2] next\n", 0) == 2);
	assert(feed(&s, "", 0) == 0);
	assert(feed(&s, "+", 0) == -1);
	assert(feed(&s, "++", 1) == -1);
	assert(feed(&s, "H17[1] wrong port\n", 0) == -1);
	s.used = 0;
	assert(feed(&s, "H17[2] partial", 1) == 2);
	assert(feed(&s, "", 1) == -1);
	s.used = 0;
	assert(feed(&s, "H17[2] bad\r\n", 0) == -1);
	s.used = 0;
	memset(full, 'x', H9Line);
	full[H9Line] = 0;
	assert(feed(&s, full, 0) == 2);
	assert(feed(&s, "\n", 0) == -1);
	return 0;
}
