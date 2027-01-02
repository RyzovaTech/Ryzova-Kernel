/* SPDX-License-Identifier: GPL-3.0-only */
/* Cross the exact gap boundary using the production comparison and output. */
#include "../monitor.c"
#include <assert.h>

int
h35sample(H35Frame *f)
{
	(void)f;
	assert(0);
	return 0;
}

int
h9input(char *s, int n)
{
	(void)s;
	(void)n;
	assert(0);
	return -1;
}

int
main(void)
{
	static Session s;
	H35Frame *a, *b;
	long long t;

	a = s.frame;
	b = a+1;
	t = 5000000000LL;
	a->roots[1] = b->roots[1] = 4;
	b->count = 1;
	b->row[0].hub = b->row[0].port = 1;
	assert(observe(&s, a, t, 0));
	assert(observe(&s, b, t+3000, 0));
	assert(observe(&s, a, t+6001, 0));
	assert(observe(&s, b, t+6000, 1));
	assert(observe(&s, a, t+7000, 0));
	return 0;
}
