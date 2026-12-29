/* SPDX-License-Identifier: GPL-3.0-only */
/* Host-only substitutions for control reads and the last directory walk. */
#include <stdio.h>
#include <unistd.h>
#include <assert.h>
#include "../h26.h"

int __real_h11snapshot(H11Probe*);
int __real_h15walk(int);

int
__wrap_h15walk(int bus)
{
	static int calls;

	if(++calls == 3 && access("third", F_OK) == 0)
		assert(rename("third", "first") == 0);
	return __real_h15walk(bus);
}

int
__wrap_h11snapshot(H11Probe *p)
{
	static int count[128];
	char name[48];
	FILE *file;

	if(!__real_h11snapshot(p))
		return 0;
	assert(p->id >= 1 && p->id <= 127);
	snprintf(name, sizeof name, "descriptor.%d.%d", p->id, ++count[p->id]);
	file = fopen(name, "rb");
	if(!file)
		return 1;
	p->id = fgetc(file);
	p->active = fgetc(file);
	assert(fread(p->device, 1, H6Device, file) == H6Device);
	p->length = fread(p->config, 1, sizeof p->config, file);
	assert(!ferror(file) && fclose(file) == 0);
	return 1;
}
