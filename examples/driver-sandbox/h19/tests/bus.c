/* SPDX-License-Identifier: GPL-3.0-only */
/* Linux fixture supplies two independent sets of endpoint-zero records. */
#include <stdio.h>
#include <string.h>
#include "../h19.h"

int
h15walk(int bus)
{
	static int pass;
	char name[32], line[H15Line];
	int key, n, ok;
	FILE *f;

#ifdef H22_RUNTIME
	/* Subsequent independent pairs represent vacancy checks. */
	f = fopen(pass++ % 2 ? "second" : "first", "rb");
#else
	f = fopen(pass++ ? "second" : "first", "rb");
#endif
	if(!f)
		return 0;
	ok = 1;
	while(fscanf(f, "%31s %d", name, &n) == 2){
		key = h15key(bus, name);
		if(key < 1 || n < 1 || n >= H15Line || fgetc(f) != '\n' ||
		   (int)fread(line, 1, n, f) != n || memchr(line, 0, n)){
			ok = 0;
			break;
		}
		line[n] = 0;
		if(!h15record(bus, key, line)){
			ok = 0;
			break;
		}
	}
	return fclose(f) == 0 && ok;
}
