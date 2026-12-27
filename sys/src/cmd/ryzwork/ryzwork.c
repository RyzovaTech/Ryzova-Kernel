/* SPDX-License-Identifier: GPL-3.0-only */
/* Routing and launch policy. The interpreter revalidates its input. */
#ifdef RYZ_PLAN9
#include <u.h>
#include <libc.h>
typedef uvlong Offset;
#define workprint print
#else
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <sys/stat.h>
typedef unsigned long long Offset;
#define workprint printf
#endif
#ifdef RYZ_PLAN9
#include <ryzmem.h>
#include <ryzdemand.h>
#define K9_PLAN9
#include <ryzlink.h>
#else
#include "../../../include/ryzmem.h"
#include "../../../include/ryzdemand.h"
#include "../../../include/ryzlink.h"
#endif

#ifdef RYZ_PLAN9
#include "universal.h"
#include "bundle.h"
#include "bundle_utf8.h"
#else
#include "../../../../ryzova/compat/macos/universal.h"
/* Keep the single-file host tool on the same plist parser as the guest. */
#define MAC_NATIVE_XML
#include "../../../../ryzova/compat/macos/bundle.c"
#endif

enum { SmallImage = 4*1024*1024 };
typedef struct WorkImage WorkImage;
struct WorkImage {
	int fd, bundle, demand;
	Offset bytes,base;
	char *target, *format, *cpu, *mode;
	char diagnostic[80];
};

static unsigned
word(unsigned char *p)
{
	return p[0] | (unsigned)p[1]<<8;
}

static unsigned
dword(unsigned char *p)
{
	return word(p) | word(p+2)<<16;
}

static int
fetch(WorkImage *w, Offset off, unsigned char *buf, unsigned n)
{
	long got;

	if(off > w->bytes || n > w->bytes-off)
		return 0;
	while(n){
		got = pread(w->fd, buf, n, w->base+off);
		if(got <= 0)
			return 0;
		buf += got;
		off += got;
		n -= got;
	}
	return 1;
}

/* W1 handles trailing overlays. Select W2 only for distant raw sections.
 * The Windows loader independently validates mappings and directories. */
static char*
largepe(WorkImage *w, Offset opt, unsigned size, unsigned n)
{
	unsigned char data[8];
	Offset table, headers, total, bytes, raw;
	unsigned i;

	table = opt+size;
	if(size < 240 || n > 16 || table+40*n > SmallImage || !fetch(w, opt+60, data, 4))
		return "unsupported large PE section table";
	total = headers = dword(data);
	if(headers < table+40*n || headers > SmallImage)
		return "invalid large PE headers";
	w->mode = "prefix";
	for(i=0; i<n; i++){
		if(!fetch(w, table+40*i+16, data, 8))
			return "truncated PE section";
		bytes = dword(data);
		raw = dword(data+4);
		if(!bytes)
			continue;
		if(raw < headers || raw+bytes > w->bytes)
			return "invalid large PE raw extent";
		total += bytes;
		if(total > SmallImage)
			return "PE headers and sections exceed 4 MiB";
		if(raw+bytes > SmallImage)
			w->mode = "sections";
	}
	return 0;
}

static char*
inspect(WorkImage *w)
{
	unsigned char h[64], pe[26];
	unsigned n, size;
	Offset off;

	w->mode = "buffer";
	if(fat_select(w->fd,w->bytes,w->demand ? w->bytes : SmallImage,&w->base,&w->bytes)<0)
		return "invalid or unsupported universal Mach-O";
	if(w->base)w->mode="universal";
	w->cpu = "amd64";
	if(!fetch(w, 0, h, 4))
		return "unknown executable format";
	if(w->bundle && dword(h) != 0xfeedfacfU)
		return "bundle requires Mach-O64";
	if(memcmp(h, "\177ELF", 4) == 0){
		if(!fetch(w, 0, h, 64))
			return "truncated ELF64 header";
		if(h[4] != 2 || h[5] != 1 || h[6] != 1 || (h[7] != 0 && h[7] != 3) || h[8] != 0)
			return "expected little-endian ELF64";
		if(word(h+18) != 62)
			return "unsupported ELF machine: expected AMD64";
		if((word(h+16) != 2 && word(h+16) != 3) || dword(h+20) != 1 ||
		   word(h+52) != 64 || word(h+54) != 56)
			return "unsupported ELF header";
		off = dword(h+32) | (Offset)dword(h+36)<<32;
		n = word(h+56);
		if(!n || n > 32 || off < 64 || off > w->bytes || 56*n > w->bytes-off)
			return "invalid ELF program table";
		if(w->bytes > SmallImage){
			if(word(h+16) != 2 || off+56*n > 4096)
				return "large ELF requires ET_EXEC and first-page program headers";
			w->mode = "segments";
		}
		w->target = "linux";
		w->format = "ELF64";
	}else if(h[0] == 'M' && h[1] == 'Z'){
		if(!fetch(w, 0, h, 64))
			return "truncated Windows DOS header";
		off = dword(h+60);
		if(off < 64 || !fetch(w, off, pe, sizeof pe))
			return "truncated Windows PE header";
		if(memcmp(pe, "PE\0\0", 4))
			return "invalid Windows PE signature";
		if(word(pe+4) != 0x8664){
#ifdef RYZ_PLAN9
			snprint(w->diagnostic, sizeof w->diagnostic,
				"unsupported PE machine 0x%ux: expected AMD64", word(pe+4));
#else
			snprintf(w->diagnostic, sizeof w->diagnostic,
				"unsupported PE machine 0x%x: expected AMD64", word(pe+4));
#endif
			return w->diagnostic;
		}
		n = word(pe+6);
		size = word(pe+20);
		if(!n || size < 112 || word(pe+24) != 0x20b ||
		   size + 40*n > w->bytes-off-24 || !(word(pe+22)&2) || (word(pe+22)&0x2000))
			return "expected PE32+ executable with section table";
		w->target = "windows";
		w->format = "PE32+";
		if(!w->demand && w->bytes > SmallImage)
			return largepe(w, off+24, size, n);
	}else if(dword(h) == 0xfeedfacfU){
		if(!fetch(w, 0, h, 32))
			return "truncated Mach-O64 header";
		if(dword(h+4) == 0x0100000c)
			w->cpu = "arm64";
		else if(dword(h+4) != 0x01000007)
			return "unsupported Mach-O CPU";
		n = dword(h+16);
		size = dword(h+20);
		if(dword(h+12) != 2 || !n || n > size/8 || size > w->bytes-32)
			return "invalid Mach-O executable commands";
		w->target = "macos";
		w->format = "Mach-O64";
		if(!w->demand && w->bytes > SmallImage)
			return "Compact Mach-O image exceeds 4 MiB";
		if(w->bundle)
			w->mode = w->base ? "bundle-universal" : "bundle";
	}else
		return "unknown executable format";
	return 0;
}

#include "deps.h"
#include "workspace.h"

/* The inspector and K1 planner use one descriptor until routing is done. */
static char*
openimage(WorkImage *w, char *path)
{
#ifdef RYZ_PLAN9
	Dir *d;

	w->fd = open(path, OREAD);
	if(w->fd < 0)
		return "application file missing";
	d = dirfstat(w->fd);
	if(d && (d->mode&DMDIR)){
		mac_bundle_select(path, w->fd, d);
		free(d);
		w->bundle = 1;
		d = dirfstat(w->fd);
	}
	if(!d || (d->mode&DMDIR) || d->length < 0){
		free(d);
		close(w->fd);
		return "expected readable application file";
	}
	w->bytes = d->length;
	free(d);
#else
	struct stat st;
	const char *error;

	w->fd = open(path, O_RDONLY|O_NONBLOCK|O_NOCTTY);
	if(w->fd < 0)
		return "application file missing";
	if(!fstat(w->fd, &st) && S_ISDIR(st.st_mode)){
		close(w->fd);
		w->fd = mac_bundle_open(path, &error);
		if(w->fd < 0)
			return (char*)error;
		w->bundle = 1;
	}
	if(fstat(w->fd, &st) || !S_ISREG(st.st_mode) || st.st_size < 0){
		close(w->fd);
		return "expected readable application file";
	}
	w->bytes = st.st_size;
#endif
	return 0;
}

#include "launch.h"
#include "large.h"
#ifdef RYZ_PLAN9
#include "process9.h"
#endif

static char*
command(int argc, char **argv)
{
	static WorkImage w;
	char *err, *op;

	if(argc < 2)
		return "expected ryzwork command";
	op = argv[1];
	if(argc == 4 && !strcmp(op, "inspect") && !strcmp(argv[2], "--large")){
		err = openimage(&w, argv[3]);
		if(err)
			return err;
		err = k10inspect(&w);
		close(w.fd);
		return err;
	}
	if(!strcmp(op, "proc")){
#ifdef RYZ_PLAN9
		k4command(argc-2, argv+2);
		return 0;
#else
		return "process control requires the Ryzova guest";
#endif
	}
	if(!strcmp(op, "plan") || !strcmp(op, "launch"))
		return corelaunch(argc-2, argv+2, !strcmp(op, "plan"));
	if(!(!strcmp(op, "libs") && argc == 4) &&
	   !(argc == 3 && (!strcmp(op, "route") || !strcmp(op, "inspect") || !strcmp(op, "deps"))))
		return "usage: ryzwork inspect|route|deps FILE | libs FILE DIR | plan|launch TARGET [OPTIONS] IMAGE [ARGS...]";
	err = openimage(&w, argv[2]);
	if(err)
		return err;
	err = inspect(&w);
	if(!err && (!strcmp(op, "deps") || argc == 4))
		err = dependencies(&w, argc == 4 ? argv[3] : 0, 0);
	close(w.fd);
	if(err || !strcmp(op, "deps") || argc == 4)
		return err;
	if(!strcmp(op, "route"))
		workprint("%s\n", w.target);
	else
#ifdef RYZ_PLAN9
		print("target=%s format=%s cpu=%s bytes=%llud mode=%s execution=compact check=header\n",
#else
		printf("target=%s format=%s cpu=%s bytes=%llu mode=%s execution=compact check=header\n",
#endif
			w.target, w.format, w.cpu, w.bytes, w.mode);
	return 0;
}

#ifdef RYZ_PLAN9
/* Fixed trusted code only. No caller-supplied bytes, path or entry point.
 * These inheritance checks do not constitute a foreign syscall sandbox. */
static volatile int canary = 17;

static void
probe(void)
{
	int token, pid;
	Waitmsg *msg;
	char *value;

	if(rfork(RFNAMEG|RFCENVG|RFFDG) < 0)
		sysfatal("private probe context: %r");
	if(putenv("ryzworkprobe", "parent") < 0 ||
	   bind("/amd64/bin", "/tmp", MREPL) < 0)
		sysfatal("probe setup: %r");
	token = open("/tmp/ryzwork", OREAD);
	if(token < 0 || access("#e/ryzworkprobe", AREAD) < 0)
		sysfatal("probe control: %r");
	pid = rfork(RFPROC|RFCNAMEG|RFCENVG|RFCFDG|RFNOTEG|RFREND|RFNOMNT);
	if(pid < 0)
		sysfatal("worker creation: %r");
	if(pid == 0){
		canary = 42;
		if(dup(token, -1) >= 0)
			_exits("descriptor inherited");
		if(access("#e/ryzworkprobe", AREAD) == 0)
			_exits("environment inherited");
		if(access("/tmp/ryzwork", AREAD) == 0)
			_exits("binding inherited");
		_exits(nil);
	}
	msg = wait();
	if(msg == nil || msg->pid != pid)
		sysfatal("worker wait: %r");
	if(msg->msg[0])
		sysfatal("isolation probe: %s", msg->msg);
	free(msg);
	value = getenv("ryzworkprobe");
	if(canary != 17 || value == nil || strcmp(value, "parent") ||
	   access("/tmp/ryzwork", AREAD) < 0 || dup(token, -1) < 0)
		sysfatal("parent controls changed");
	print("worker=native memory=private fd=clear env=clear binding=clear foreign-native=disabled\n");
	exits(nil);
}

void
main(int argc, char **argv)
{
	char *err;
	int state;

	state = workspace(argc, argv);
	if(state == 0)
		sysfatal("invalid, missing or conflicting workspace");
	if(state == 1)
		exits(nil);
	if(argc == 2 && strcmp(argv[1], "probe") == 0)
		probe();
	err = command(argc, argv);
	if(err)
		sysfatal("%s", err);
	exits(nil);
}
#else
int
main(int argc, char **argv)
{
	char *err;
	int state;

	state = workspace(argc, argv);
	if(state >= 0)
		return !state;
	err = command(argc, argv);
	if(err)
		fprintf(stderr, "%s\n", err);
	return err != 0;
}
#endif
