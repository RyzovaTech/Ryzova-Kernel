/* SPDX-License-Identifier: GPL-3.0-only */
/* Only this Linux adapter interprets @ actions. The broker receives
 * ordinary lines and ticks and starts the real H7 and H11 processes. */
#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "h16.h"
#include "fixture.h"

extern int diskfault;
int hidworker(unsigned);
int diskworker(unsigned);

static int slot, pinned[H2MaxWorkers], gone, moved, changed, report, badstatus;
static int endpoint, mode, down, drop, closing, during, phase, duplicate;
static unsigned char tag[4];
static int watching, terminate;

int __real_h2start(unsigned, int*);

/* Record only a worker launched by this test. Leave the child wait
 * receipt for the real broker to collect. */
int
__wrap_h2start(unsigned kind, int *fd)
{
	watching = __real_h2start(kind, fd);
	return watching;
}

int
h2worker(unsigned kind)
{
	diskfault = fault;
	return kind == H11Disk ? diskworker(kind) : hidworker(kind);
}

int
h8dedicated(void)
{
	return !getenv("H16_ORDINARY");
}

void
h16switch(int n)
{
	assert(!endpoint && !mode && !phase && n >= 0 && n < H2MaxWorkers);
	slot = n;
}

void
h9ticket(char *s, int seq)
{
	snprintf(s, H9Ticket, "t%d", seq);
}

int
h9find(int hub, int port)
{
	assert(!pinned[slot]);
	if(duplicate)
		return -1;
	if(hub != 1 || port < 1 || port > 4 || (gone && port == 1))
		return 0;
	return port+2;
}

int
h9here(int id, int hub, int port)
{
	assert(pinned[slot] == id && hub == 1 && port+2 == id);
	return id != 3 || (!gone && !moved);
}

int
h8connect(int id)
{
	int i;

	for(i = 0; i < H2MaxWorkers; i++)
		assert(pinned[i] != id);
	assert(!pinned[slot]);
	pinned[slot] = id;
	printf("TEST pin=%d\n", id);
	return 1;
}

void
h8disconnect(void)
{
	assert(pinned[slot] && !mode && !phase && !endpoint);
	printf("TEST release=%d\n", pinned[slot]);
	pinned[slot] = 0;
}

int
h11snapshot(H11Probe *p)
{
	unsigned char disk[] = {9,2,32,0,1,1,0,128,50,9,4,0,0,2,8,6,80,0,
		7,5,4,2,0,2,0,7,5,135,2,0,2,0};

	assert(pinned[slot]);
	memset(p, 0, sizeof *p);
	p->id = pinned[slot];
	p->active = 1;
	memcpy(p->device, info, sizeof info);
	if(p->id == 3 && changed)
		p->device[8]++;
	if(p->id == 3 || p->id == 6){
		memcpy(p->config, config, sizeof config);
		p->length = sizeof config;
	}else{
		memcpy(p->config, disk, sizeof disk);
		p->length = sizeof disk;
	}
	return 1;
}

int
h8snapshot(H8Device *dev)
{
	H11Probe p;

	return h11snapshot(&p) && h9parse(dev, p.id, p.device, H6Device, p.config, p.length, p.active);
}

int
h8descriptor(H8Interface *f, unsigned char *data)
{
	assert(f->report && pinned[slot]);
	if(f->port.key.protocol == Pointer)
		memcpy(data, motion, sizeof motion);
	else
		memcpy(data, keys, sizeof keys);
	if(report)
		data[7]++;
	return 1;
}

int
h8open(H8Interface *f)
{
	assert(!endpoint && !mode && (pinned[slot] == 3 || pinned[slot] == 6));
	endpoint = f->port.number;
	assert(endpoint == 1 || endpoint == 2);
	return 30+endpoint;
}

int
h8protocol(int id)
{
	assert(endpoint && endpoint == id);
	return mode;
}

int
h8select(int id, int value)
{
	assert(h8protocol(id) != value);
	mode = value;
	return 1;
}

int
h8read(int fd, unsigned char *out)
{
	unsigned char packet[] = {7, 0xbd, 0xff, 6, 0};

	assert(fd == 30+endpoint && mode);
	if(terminate){
		siginfo_t info;

		assert(watching > 0 && kill(watching, SIGKILL) == 0);
		assert(waitid(P_PID, watching, &info, WEXITED|WNOWAIT) == 0);
		assert(info.si_code == CLD_KILLED && info.si_status == SIGKILL);
		puts("TEST SIGKILL during HID sample");
		terminate = 0;
	}
	printf("TEST input=%d interface=%d\n", pinned[slot], endpoint);
	if(drop)
		gone = 1;
	if(endpoint == 2){
		memcpy(out, packet, sizeof packet);
		return sizeof packet;
	}
	down = !down;
	out[0] = 11;
	out[1] = 0;
	out[2] = down ? 2 : 0;
	return 3;
}

int
h11open(int id, int ep, int out)
{
	assert((id == 4 || id == 5) && pinned[slot] == id);
	assert(phase == out && ep == (out ? 4 : 7));
	phase++;
	return 41+out;
}

int
h8close(int fd)
{
	if(fd < 40){
		assert(!mode && endpoint && fd == 30+endpoint);
		endpoint = 0;
		if(during)
			moved = 1;
	}else if(fd == 42){
		assert(phase == 5);
		phase = 1;
	}else{
		assert(fd == 41 && phase == 1);
		phase = 0;
	}
	return !closing;
}

unsigned
h11tag(void)
{
	return 0x04030201;
}

int
h11send(int fd, unsigned char *data, int n)
{
	unsigned char expected[] = {1,2,3,4};
	unsigned char cmd[31] = {'U','S','B','C',1,2,3,4,8,0,0,0,128,0,10,37};

	assert(fd == 42 && phase == 2 && n == 31 && !memcmp(data, cmd, 31));
	memcpy(tag, expected, sizeof tag);
	printf("TEST capacity=%d\n", pinned[slot]);
	phase++;
	return 1;
}

int
h11read(int fd, unsigned char *out, int n)
{
	unsigned char data[] = {0,0,127,255,0,0,2,0};
	unsigned char status[13] = {'U','S','B','S'};

	assert(fd == 41 && phase >= 3 && phase < 5);
	if(phase++ == 3){
		assert(n == 8);
		if(pinned[slot] == 5)
			data[2] = 255;
		memcpy(out, data, n);
	}else{
		assert(n == 13);
		memcpy(status+4, tag, 4);
		status[4] ^= badstatus;
		memcpy(out, status, n);
	}
	return n;
}

int
h9input(char *buf, int size)
{
	int status;
	static int ticks;

	assert(!endpoint && !mode && !phase);
	assert(waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD);
	if(ticks++ < 2)
		return 0;
	if(!fgets(buf, size, stdin))
		return -1;
	if(*buf != '@')
		return strlen(buf);
	if(!strcmp(buf, "@exit\n"))
		fault = Fexit;
	else if(!strcmp(buf, "@kill\n"))
		terminate = 1;
	else if(!strcmp(buf, "@badreply\n"))
		fault = Fvalue;
	else if(!strcmp(buf, "@short\n"))
		fault = Fshort;
	else if(!strcmp(buf, "@ok\n"))
		fault = Fnormal;
	else if(!strcmp(buf, "@gone\n"))
		gone = 1;
	else if(!strcmp(buf, "@attach\n"))
		gone = 0;
	else if(!strcmp(buf, "@move\n"))
		during = 1;
	else if(!strcmp(buf, "@drop\n"))
		drop = 1;
	else if(!strcmp(buf, "@device\n"))
		changed = 1;
	else if(!strcmp(buf, "@report\n"))
		report = 1;
	else if(!strcmp(buf, "@status\n"))
		badstatus = 1;
	else if(!strcmp(buf, "@close\n"))
		closing = 1;
	else if(!strcmp(buf, "@broken\n"))
		duplicate = 1;
	else if(!strcmp(buf, "@remove\n"))
		assert(unlink("h4-registry/motion.1.pointer.any") == 0);
	else if(!strcmp(buf, "@module\n"))
		assert(unlink("../h5/modules/rotate.rzmod") == 0);
	else if(!strcmp(buf, "@binary\n")){
		memcpy(buf, "quit\0x\n", 7);
		return 7;
	}else
		assert(!strcmp(buf, "@tick\n"));
	return 0;
}
