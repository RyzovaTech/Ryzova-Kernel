/* SPDX-License-Identifier: GPL-3.0-only */
/* Only the Linux fixture maps each synthetic port number to one device
 * in H16's existing transport. The native target uses h9/native.c. */
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include "../h18.h"

int __real_h9find(int, int);
int __real_h9here(int, int, int);

int
__wrap_h9find(int hub, int port)
{
	return hub <= 4 ? __real_h9find(1, port) : -1;
}

int
__wrap_h9here(int id, int hub, int port)
{
	return hub <= 4 && __real_h9here(id, 1, port);
}

int
h18root(int id, char *buf, int size)
{
	int n, fd;

	if(id > 4)
		return -1;
	fd = open("root.ctl", O_RDONLY);
	if(fd < 0)
		return snprintf(buf, size, "enabled control rw speed high maxpkt 64 ntds 1 pollival 0 "
			"samplesz 0 hz 0 uframes 0 hub 0 port 0 rootport 0 addr 0 busy\n"
			"roothub csp 0x000009 ports 4 xhci\n");
	n = read(fd, buf, size);
	close(fd);
	return n;
}
