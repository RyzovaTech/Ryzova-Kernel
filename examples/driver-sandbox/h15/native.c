/* SPDX-License-Identifier: GPL-3.0-only */
#include <u.h>
#include <libc.h>
#include "h15.h"

/* Open only the control files exported by devusb and devpci. Never use
 * the USB product text or PCI BAR addresses to construct a path. */
static int
record(int bus, char *root, char *name)
{
	char path[64], line[H15Line];
	int key, fd, n;

	key = h15key(bus, name);
	if(key <= 0)
		return key == 0;
	snprint(path, sizeof path, "%s/%s%s", root, name, bus == H15Usb ? "/ctl" : "");
	fd = open(path, OREAD|OCEXEC);
	if(fd < 0)
		return 0;
	n = read(fd, line, sizeof line-1);
	if(close(fd) < 0 || n <= 0 || memchr(line, 0, n))
		return 0;
	line[n] = 0;
	return h15record(bus, key, line);
}

int
h15walk(int bus)
{
	char *root;
	Dir *entries;
	int fd, i, n, seen, ok;

	root = bus == H15Usb ? "/dev/usb" : "#$/pci";
	fd = open(root, OREAD|OCEXEC);
	if(fd < 0)
		return 0;
	seen = 0;
	ok = 1;
	while((n = dirread(fd, &entries)) > 0){
		for(i = 0; i < n; i++)
			if(++seen > 2048 || !record(bus, root, entries[i].name)){
				ok = 0;
				break;
			}
		free(entries);
		if(!ok)
			break;
	}
	return close(fd) == 0 && n == 0 && ok;
}
