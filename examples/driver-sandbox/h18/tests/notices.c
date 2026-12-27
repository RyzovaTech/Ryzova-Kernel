/* SPDX-License-Identifier: GPL-3.0-only */
#include <assert.h>
#include <string.h>
#include <unistd.h>
#include "../h18.h"

static int notices;

int
h10slot(void)
{
	return 2;
}

void
h18detach(int i)
{
	assert(i == 1);
	notices++;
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

	assert(feed(&s, "H18[2] text", 1) == 2);
	assert(feed(&s, "!+\n", 1) == 2 && !notices);
	assert(feed(&s, "!+H18[2] !", 1) == 1 && notices == 1);
	assert(feed(&s, "report\n!", 0) == 2 && notices == 2);
	assert(feed(&s, "+!", 1) == 1 && notices == 3);
	assert(feed(&s, "!!", 0) == 2 && notices == 5);
	assert(feed(&s, "H17[2] !\n", 0) == -1 && notices == 5);
	return 0;
}
