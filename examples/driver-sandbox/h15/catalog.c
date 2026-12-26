/* SPDX-License-Identifier: GPL-3.0-only */
/* One bounded inventory per invocation. No saved approvals or device paths. */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#define ids "%04ux:%04ux"
#define classid "%02ux.%02ux.%02ux"
#else
#include <stdio.h>
#include <string.h>
#define print printf
#define ids "%04x:%04x"
#define classid "%02x.%02x.%02x"
#endif
#include "h15.h"

enum {
	All, Disk, Mouse, Keys, Network, Display, Audio, StorageCtl, UsbCtl, Bridge, Other,
	Unavailable, Busy, Unsupported, Candidate,
};

static char *roles[] = {
	"all", "disk", "mouse", "keyboard", "network", "display", "audio",
	"storage-controller", "usb-controller", "bridge", "other",
};

typedef struct Peripheral Peripheral;
typedef struct Function Function;
struct Peripheral {
	int id, hub, port, state, count;
	unsigned vendor, product;
	int role[H8Max];
	H11Match match;
};
struct Function {
	int bdf, role;
	unsigned base, sub, prog, vendor, product;
};

static Peripheral usb[H15MaxUsb];
static Function pci[H15MaxPci];
static int nusb, npci;
static unsigned char seen[128];

/* All accepted components have at most three decimal digits. Reject
 * leading zero aliases, signs, trailing text and noncanonical paths. */
static int
decimal(char **cursor, int max)
{
	char *p;
	int n;

	p = *cursor;
	if(*p < '0' || *p > '9' || (*p == '0' && p[1] >= '0' && p[1] <= '9'))
		return -1;
	n = 0;
	while(*p >= '0' && *p <= '9'){
		n = n*10+*p++-'0';
		if(n > max)
			return -1;
	}
	*cursor = p;
	return n;
}

/* Zero skips data endpoints and unrelated directory entries. A PCI key
 * is BDF+1 so that 0.0.0ctl is a valid function. */
int
h15key(int bus, char *name)
{
	char *p;
	int a, b, c, n;

	n = strlen(name);
	if(bus == H15Usb){
		if(n < 4 || strncmp(name, "ep", 2) || strcmp(name+n-2, ".0"))
			return 0;
		p = name+2;
		a = decimal(&p, 127);
		return a > 0 && !strcmp(p, ".0") ? a : -1;
	}
	if(bus != H15Pci || n < 3 || strcmp(name+n-3, "ctl"))
		return 0;
	p = name;
	a = decimal(&p, 255);
	if(a < 0 || *p++ != '.')
		return -1;
	b = decimal(&p, 31);
	if(b < 0 || *p++ != '.')
		return -1;
	c = decimal(&p, 7);
	if(c < 0 || strcmp(p, "ctl"))
		return -1;
	return 1+(a<<8)+(b<<3)+c;
}

static int
hexfield(char *s, int n, unsigned *out)
{
	unsigned x;
	int d;

	x = 0;
	while(n-- > 0){
		d = *s++;
		if(d >= '0' && d <= '9')
			d -= '0';
		else if(d >= 'a' && d <= 'f')
			d -= 'a'-10;
		else if(d >= 'A' && d <= 'F')
			d -= 'A'-10;
		else
			return 0;
		x = (x<<4) | d;
	}
	*out = x;
	return 1;
}

/* Read only the kernel's fixed class and vendor/product prefix. Never
 * relay the suffix (interrupt and BAR details) to the terminal. */
static int
pcirecord(int key, char *line)
{
	Function f;
	int i;

	if(npci == H15MaxPci || key < 1 || key > 65536 ||
	   strlen(line) < 20 || !strchr(line, '\n') || line[2] != '.' || line[5] != '.' ||
	   line[8] != ' ' || line[13] != '/' || line[18] != ' ' ||
	   !hexfield(line, 2, &f.base) || !hexfield(line+3, 2, &f.sub) ||
	   !hexfield(line+6, 2, &f.prog) || !hexfield(line+9, 4, &f.vendor) ||
	   !hexfield(line+14, 4, &f.product) || f.vendor == 0xffff)
		return 0;
	f.bdf = key-1;
	f.role = Other;
	switch(f.base){
	case 1: f.role = StorageCtl; break;
	case 2: f.role = Network; break;
	case 3: f.role = Display; break;
	case 4:
		if(f.sub == 1 || f.sub == 3)
			f.role = Audio;
		break;
	case 6: f.role = Bridge; break;
	case 12:
		if(f.sub == 3)
			f.role = UsbCtl;
		break;
	}
	for(i = npci; i && pci[i-1].bdf > f.bdf; i--)
		pci[i] = pci[i-1];
	if(i && pci[i-1].bdf == f.bdf)
		return 0;
	pci[i] = f;
	npci++;
	return 1;
}

int
h15record(int bus, int key, char *line)
{
	Peripheral row;
	int i, busy;

	if(bus == H15Pci)
		return pcirecord(key, line);
	memset(&row, 0, sizeof row);
	if(bus != H15Usb || key < 1 || key > 127 || seen[key] ||
	   !h9location(line, &row.hub, &row.port, &busy))
		return 0;
	seen[key] = 1;
	if(!row.hub)
		return 1;	/* root hub */
	if(nusb == H15MaxUsb)
		return 0;
	row.id = key;
	row.state = busy ? Busy : Unavailable;
	for(i = nusb; i > 0; i--){
		if(usb[i-1].hub < row.hub || (usb[i-1].hub == row.hub && usb[i-1].port < row.port))
			break;
		if(usb[i-1].hub == row.hub && usb[i-1].port == row.port)
			return 0;
		usb[i] = usb[i-1];
	}
	usb[i] = row;
	nusb++;
	return 1;
}

static int
probe(Peripheral *r)
{
	H11Probe p, again;
	H8Device hid;
	int i;

	if(!h8connect(r->id) || !h9here(r->id, r->hub, r->port) ||
	   !h11snapshot(&p) || p.id != r->id || p.length < 9 || p.length > H8Config ||
	   !h11snapshot(&again) || again.id != p.id || again.length != p.length ||
	   again.active != p.active || memcmp(p.device, again.device, H6Device) ||
	   memcmp(p.config, again.config, p.length) || !h9here(r->id, r->hub, r->port))
		return Unavailable;
	if(!h11match(&p, &r->match))
		return Unsupported;
	r->vendor = p.device[8] | (p.device[9]<<8);
	r->product = p.device[10] | (p.device[11]<<8);
	if(r->match.driver->probe == h11storage){
		r->count = 1;
		r->role[0] = Disk;
	}else{
		if(!h9parse(&hid, p.id, p.device, H6Device, p.config, p.length, p.active))
			return Unsupported;
		r->count = hid.count;
		for(i = 0; i < hid.count; i++)
			if(hid.iface[i].report)
				r->role[i] = hid.iface[i].port.key.protocol == Pointer ? Mouse : Keys;
	}
	return Candidate;
}

static int
showpci(int role)
{
	Function *f;
	int i, count;

	count = 0;
	for(i = 0; i < npci; i++){
		f = pci+i;
		if(role != All && role != f->role)
			continue;
		if(print("H15_PCI bdf=%d.%d.%d class=" classid " vidpid=" ids " role=%s inventory-only=yes\n",
		   f->bdf>>8, (f->bdf>>3)&31, f->bdf&7, f->base, f->sub, f->prog,
		   f->vendor, f->product, roles[f->role]) < 0)
			return -1;
		count++;
	}
	return count;
}

/* Reopen only the chosen device. A selection is a review hint. A later
 * run must still perform H11's independent driver and token checks. */
static int
selected(Peripheral *r, int role)
{
	int ok;

	ok = h8connect(r->id) && h9here(r->id, r->hub, r->port) &&
		h11same(&r->match) && h9here(r->id, r->hub, r->port);
	h8disconnect();
	if(!ok){
		print("H15_DENIED attachment changed\n");
		return 0;
	}
	if(print("H15_SELECTED id=%d hub=%d port=%d role=%s driver=%s auto-bind=no\n",
	   r->id, r->hub, r->port, roles[role], r->match.driver->name) < 0 ||
	   print("H15_TOKEN %s\n", r->match.token) < 0)
		return 0;
	if(role == Disk)
		return print("H15_NEXT ./h15hw watch %d %d\n", r->hub, r->port) >= 0;
	return print("H15_NEXT ./h15hw scan %d\n", r->id) >= 0;
}

int
h15command(int argc, char **argv)
{
	Peripheral *r, *pick;
	int role, choose, hub, port, missing, found, pcirows, i, j;

	choose = !strcmp(argv[1], "select");
	role = All;
	hub = port = 0;
	if(!strcmp(argv[1], "list")){
		if(argc != 2)
			goto usage;
	}else{
		if(argc != 3 && !(choose && argc == 5))
			goto usage;
		for(role = Disk; role <= Other; role++)
			if(!strcmp(argv[2], roles[role]))
				break;
		if(role > Other || (choose && role > Keys))
			goto usage;
		if(argc == 5 && (!(hub = h6address(argv[3])) || !(port = h6address(argv[4]))))
			goto usage;
	}
	if(!h8dedicated()){
		print("H15_DENIED dedicated USB guest required\n");
		return 0;
	}
	nusb = npci = 0;
	memset(seen, 0, sizeof seen);
	if(((role == All || role > Keys) && !h15walk(H15Pci)) ||
	   (role <= Keys && !h15walk(H15Usb))){
		print("H15_DENIED incomplete inventory\n");
		return 0;
	}
	pcirows = showpci(role);
	if(pcirows < 0)
		return 0;
	pick = 0;
	missing = found = 0;
	for(i = 0; i < nusb; i++){
		r = usb+i;
		if(hub && (hub != r->hub || port != r->port))
			continue;
		if(r->state != Busy){
			r->state = probe(r);
			h8disconnect();
		}
		if(r->state != Candidate){
			if(r->state != Unsupported)
				missing++;
			if(role == All && print("H15_USB id=%d hub=%d port=%d state=%s\n",
			   r->id, r->hub, r->port, r->state == Busy ? "busy" :
			   r->state == Unsupported ? "unsupported" : "unavailable") < 0)
				return 0;
			continue;
		}
		for(j = 0; j < r->count; j++){
			if(!r->role[j] || (role != All && role != r->role[j]))
				continue;
			if(!choose && print("H15_USB id=%d hub=%d port=%d interface=%d vidpid=" ids
			   " role=%s candidate=%s\n", r->id, r->hub, r->port, j, r->vendor, r->product,
			   roles[r->role[j]], r->match.driver->name) < 0)
				return 0;
			pick = r;
			found++;
		}
	}
	if(!choose)
		return print("H15_END pci=%d usb-interfaces=%d unresolved=%d auto-bind=no\n",
			pcirows, found, missing) >= 0;
	if(missing || found != 1){
		print("H15_DENIED matches=%d unresolved=%d\n", found, missing);
		return 0;
	}
	return selected(pick, role);
usage:
	print("H15_USAGE list | find ROLE | select disk|mouse|keyboard [HUB PORT]\n");
	return 0;
}
