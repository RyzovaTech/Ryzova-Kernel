/* SPDX-License-Identifier: GPL-3.0-only */
#include <u.h>
#include <libc.h>
#include <thread.h>
#include "usb.h"
#include "h11.h"
#include "qemu.h"

int
h11open(int id, int ep, int output)
{
	char path[48];

	if(id < 1 || id > 127 || ep < 1 || ep > 15)
		return -1;
	snprint(path, sizeof path, "/dev/usb/ep%d.%d/data", id, ep);
	return open(path, (output ? OWRITE : OREAD)|OCEXEC);
}

int
h11read(int fd, uchar *buf, int size)
{
	return h2readusb(fd, buf, size);
}

int
h11send(int fd, uchar *buf, int size)
{
	return size == H11Command && h2send(fd, buf, size);
}

unsigned
h11tag(void)
{
	return (unsigned)nsec() ^ (unsigned)getpid();
}
