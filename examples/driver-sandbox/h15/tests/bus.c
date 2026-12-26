/* SPDX-License-Identifier: GPL-3.0-only */
/* Synthetic kernel inventory. Any transfer beyond descriptor probes fails the test. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "h15.h"
#include "fixture.h"

static int connected, visits[128], snapshots[128];

static int
test(char *s)
{
	return !strcmp(getenv("H15_CASE"), s);
}

int
h8dedicated(void)
{
	return !test("ordinary");
}

static int
usbrow(int id, int hub, int port, char *state)
{
	char name[32], line[512];

	snprintf(name, sizeof name, "ep%d.0", id);
	snprintf(line, sizeof line,
		"enabled control rw speed high maxpkt 64 ntds 1 pollival 0 samplesz 0 hz 0 uframes 0 "
		"hub %d port %d rootport 5 addr 2 %s\nH15_SELECTED injected\033[2J\n", hub, port, state);
	if(test("truncated") && id == 5)
		*strchr(line, '\n') = 0;
	return h15record(H15Usb, h15key(H15Usb, name), line);
}

static int
pcirow(char *name, char *prefix)
{
	char line[128];

	snprintf(line, sizeof line, "%s  12 0:fe000000 4096\n", prefix);
	return h15record(H15Pci, h15key(H15Pci, name), line);
}

static void
keys(void)
{
	char name[48];
	int i;
	char *bad[] = {"0.0.8ctl", "0.32.0ctl", "256.1.0ctl", "01.0.0ctl", "0.0.0/ctl",
		"../0.0.0ctl", "0.0.-1ctl", "ctl", "0.0.0raw", "0.0.0ctl/x", "0.0.0ctl "};
	char *ep[] = {"ep128.0", "ep-1.0", "ep0.0", "ep1.1", "ep01.0", "ep1.0/data",
		"ep1.0/../ep2.0", "ep1.00", "ep1.0\n", "ep.0", "ep999999999999.0"};

	for(i = 0; i < 65536; i++){
		snprintf(name, sizeof name, "%d.%d.%dctl", i>>8, (i>>3)&31, i&7);
		assert(h15key(H15Pci, name) == i+1);
	}
	for(i = 1; i <= 127; i++){
		snprintf(name, sizeof name, "ep%d.0", i);
		assert(h15key(H15Usb, name) == i);
	}
	for(i = 0; i < (int)(sizeof bad/sizeof bad[0]); i++)
		assert(h15key(H15Pci, bad[i]) <= 0);
	for(i = 0; i < (int)(sizeof ep/sizeof ep[0]); i++)
		assert(h15key(H15Usb, ep[i]) <= 0);
	puts("TEST PCI=65536 USB=127 malformed=22");
}

int
h15walk(int bus)
{
	int i;

	printf("TEST walk=%d\n", bus);
	if(test("empty"))
		return 1;
	if(bus == H15Pci){
		if(test("keys"))
			keys();
		if(test("pci-limit") || test("pci-over")){
			for(i = 0; i < 64+test("pci-over"); i++)
				if(!h15record(bus, i+1, "00.00.00 1234/5678   0\n"))
					return 0;
			return 1;
		}
		if(test("bad-pci"))
			return pcirow("0.0.0ctl", getenv("H15_PCI"));
		if(!pcirow("255.31.7ctl", "ff.02.03 0001/00AB") ||
		   !pcirow("0.4.0ctl", "0c.03.30 1b36/000d") ||
		   !pcirow("0.1.1ctl", "01.06.01 1234/5678") ||
		   !pcirow("0.2.0ctl", "03.00.00 1234/1111") ||
		   !pcirow("0.3.0ctl", "04.03.00 8086/1234") ||
		   !pcirow("0.0.0ctl", "06.00.00 8086/1237") ||
		   !pcirow("0.5.0ctl", "02.00.00 1AF4/1000"))
			return 0;
		if(test("dup-pci"))
			return pcirow("0.3.0ctl", "04.03.00 8086/1234");
		return !test("pci-error");
	}
	assert(bus == H15Usb);
	if(test("usb-limit") || test("usb-over")){
		for(i = 1; i <= 32+test("usb-over"); i++)
			if(!usbrow(i, 1, i, "busy"))
				return 0;
		return 1;
	}
	if(!usbrow(1, 0, 0, "busy") || !usbrow(5, 2, 3, test("bad-state") ? "ready" : "idle"))
		return 0;
	if(test("dup-id"))
		return usbrow(5, 2, 4, "idle");
	if(test("dup-port"))
		return usbrow(6, 2, 3, "idle");
	if(test("second") || test("busy") || test("unavailable"))
		if(!usbrow(6, 2, 4, test("busy") ? "busy" : "idle"))
			return 0;
	return usbrow(3, 1, 1, "idle") && !test("usb-error");
}

int
h8connect(int id)
{
	assert(!connected && (id == 3 || id == 5 || id == 6));
	assert(id != 6 || !test("busy"));
	connected = id;
	visits[id]++;
	printf("TEST connect=%d\n", id);
	return !(id == 6 && test("unavailable")) && !(visits[id] == 2 && test("gone"));
}

void
h8disconnect(void)
{
	assert(connected);
	printf("TEST release=%d\n", connected);
	connected = 0;
}

int
h9here(int id, int hub, int port)
{
	assert(id == connected);
	assert((id == 3 && hub == 1 && port == 1) || (id >= 5 && hub == 2 && port == id-2));
	return !(visits[id] == 2 && test("moved"));
}

int
h11snapshot(H11Probe *p)
{
	unsigned char disk[] = {9,2,32,0,1,1,0,128,50,9,4,0,0,2,8,6,80,0,
		7,5,4,2,0,2,0,7,5,135,2,0,2,0};
	int id = connected;

	assert(id);
	memset(p, 0, sizeof *p);
	p->id = id;
	p->active = 1;
	memcpy(p->device, device, sizeof device);
	snapshots[id]++;
	if(id == 3){
		p->length = sizeof composite;
		memcpy(p->config, composite, sizeof composite);
		if(test("two-mice"))
			p->config[32] = Pointer;
		return 1;
	}
	p->length = sizeof disk;
	memcpy(p->config, disk, sizeof disk);
	if(test("foreign")){
		p->device[8] = 0x34;
		p->device[9] = 0x12;
	}
	if(test("uas"))
		p->config[16] = 98;
	if(test("duplicate-ep"))
		p->config[27] = 132;
	if(test("inactive"))
		p->active = 0;
	if(test("oversize"))
		p->length = H8Config+1;
	if(test("changed") && snapshots[id] == 2)
		p->config[8]++;
	if(test("replaced") && visits[id] == 2)
		p->device[8]++;
	if(test("address"))
		p->id = 42;
	return !(test("unplug") && snapshots[id] == 2);
}

int h11open(int a, int b, int c) { (void)a; (void)b; (void)c; abort(); }
int h11send(int a, unsigned char *b, int c) { (void)a; (void)b; (void)c; abort(); }
int h11read(int a, unsigned char *b, int c) { (void)a; (void)b; (void)c; abort(); }
int h8close(int a) { (void)a; abort(); }
unsigned h11tag(void) { abort(); }
int
h8request(int a, int b, char *c, char **d, H8Review *e)
{
	(void)a; (void)b; (void)c; (void)d; (void)e;
	abort();
}
