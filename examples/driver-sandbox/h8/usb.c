/* SPDX-License-Identifier: GPL-3.0-only */
#include <u.h>
#include <libc.h>
#include <thread.h>
#include "usb.h"
#include "h8.h"
#include "qemu.h"
#ifdef H9_RUNTIME
#include "../h9/h9.h"
#endif

#ifdef H11_RUNTIME
#include "../h11/h11.h"
#endif

static Dev *device;

#ifdef H16_RUNTIME
#include "../h16/h16.h"

/* H16 is single-threaded. Park the old control channel without releasing
 * its pin, then restore the next one for the existing USB adapters. */
void
h16switch(int slot)
{
	static Dev *saved[H2MaxWorkers];
	static int active;

	saved[active] = device;
	device = saved[slot];
	saved[slot] = nil;
	active = slot;
}
#endif

int
h8dedicated(void)
{
	return h2dedicated();
}

int
h8connect(int address)
{
	char path[48];

	snprint(path, sizeof path, "/dev/usb/ep%d.0", address);
	device = opendev(path);
	return device && device->id == address && opendevdata(device, ORDWR) >= 0;
}

void
h8disconnect(void)
{
	if(device)
		closedev(device);
	device = nil;
}

static int
descriptors(uchar *info, uchar *config, uchar *active)
{
	int type, n;

	type = Rd2h|Rstd|Rdev;
	if(usbcmd(device, type, Rgetdesc, Ddev<<8, 0, info, H6Device+1) != H6Device)
		return 0;
	n = usbcmd(device, type, Rgetdesc, Dconf<<8, 0, config, H8Config+1);
	if(n <= 0 || usbcmd(device, type, Rgetconf, 0, 0, active, 1) != 1)
		return 0;
	return n;
}

#ifdef H11_RUNTIME
int
h11snapshot(H11Probe *p)
{
	p->id = device->id;
	p->length = descriptors(p->device, p->config, &p->active);
	return p->length > 0;
}
#endif

int
h8snapshot(H8Device *dev)
{
	uchar info[H6Device+1], config[H8Config+1], active;
	int n;

	n = descriptors(info, config, &active);
	if(n <= 0)
		return 0;
#ifdef H9_RUNTIME
	return h9parse(dev, device->id, info, H6Device, config, n, active);
#else
	return h8parse(dev, device->id, info, H6Device, config, n, active);
#endif
}

int
h8descriptor(H8Interface *f, uchar *out)
{
	return usbcmd(device, Rd2h|Rstd|Riface, Rgetdesc, Dreport<<8,
		f->port.number, out, f->report+1) == f->report;
}

/* HID protocol requests use the interface number, never the endpoint. */
int
h8protocol(int number)
{
	uchar mode;

	if(usbcmd(device, Rd2h|Rclass|Riface, 3, 0, number, &mode, 1) != 1)
		return -1;
	return mode;
}

int
h8select(int number, int mode)
{
	return usbcmd(device, Rh2d|Rclass|Riface, 11, mode, number, nil, 0) == 0 &&
		h8protocol(number) == mode;
}

int
h8open(H8Interface *f)
{
	char path[48];

	snprint(path, sizeof path, "/dev/usb/ep%d.%d/data", device->id, f->port.endpoint&15);
	return open(path, OREAD|OCEXEC);
}

int
h8read(int fd, uchar *buf)
{
	return h2readusb(fd, buf, H7Packet+1);
}

int
h8close(int fd)
{
	return close(fd) == 0;
}
