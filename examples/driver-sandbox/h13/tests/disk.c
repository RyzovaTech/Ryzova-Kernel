/* SPDX-License-Identifier: GPL-3.0-only */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include "../h13.h"

/* Make a spurious zero-byte write after a one-byte ACK fail every
 * time, as it can on Linux when the peer has already replied and exited. */
ssize_t __real_write(int, const void*, size_t);

ssize_t
__wrap_write(int fd, const void *buf, size_t n)
{
	if(!n){
		errno = EPIPE;
		return -1;
	}
	return __real_write(fd, buf, n);
}

void
h13testfault(char *s)
{
	if(!s)
		return;
	if(!strcmp(s, "outside"))
		fault = Ftag;
	if(!strcmp(s, "oversize"))
		fault = Fkind;
	if(!strcmp(s, "fakefile"))
		fault = Fshort;
}

unsigned
h13testblocks(void)
{
	struct stat st;

	assert(!stat(getenv("H13_DISK"), &st));
	assert(st.st_size > 0 && !(st.st_size%H13Sector));
	return st.st_size/H13Sector;
}

int
h13testread(unsigned lba, unsigned char *data, int n)
{
	FILE *image;
	char *s;
	static int once, maps;

	assert(n == H13Sector);
	s = getenv("H12_CASE");
	if(s && !strcmp(s, "fragment") && lba == 20000 && !once++)
		return 0;
	image = fopen(getenv("H13_DISK"), "rb");
	assert(image && !fseek(image, (long)lba*H13Sector, SEEK_SET));
	assert(fread(data, 1, n, image) == (size_t)n);
	assert(!fclose(image));
	if(!lba && ++maps == 2 && s && !strcmp(s, "remap"))
		data[454] ^= 1;
	return 1;
}
