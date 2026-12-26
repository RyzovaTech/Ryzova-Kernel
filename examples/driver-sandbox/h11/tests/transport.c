/* SPDX-License-Identifier: GPL-3.0-only */
/* Linux-only USB adapter. The real H2 process transport runs the decoder. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../h11.h"

static int connected, input, output, probes, writes, reads;
static unsigned char tag[4];
static char *scenario;

static int
test(char *s)
{
	return scenario && !strcmp(scenario, s);
}

static void
disk(H11Probe *p)
{
	unsigned char d[] = {18,1,0,3,0,0,0,9,0xf4,0x46,1,0,0,0,1,2,3,1};
	unsigned char c[] = {9,2,44,0,1,1,6,0xc0,0,9,4,0,0,2,8,6,80,0,
		7,5,129,2,0,4,0,6,48,15,0,0,0,7,5,2,2,0,4,0,6,48,15,0,0,0};

	memset(p, 0, sizeof *p);
	p->id = 5;
	p->length = sizeof c;
	p->active = 1;
	memcpy(p->device, d, sizeof d);
	memcpy(p->config, c, sizeof c);
}

static void
checks(void)
{
	H11Probe p, changed;
	H11Capacity result;
	H11Match m;
	unsigned char frame[H11Frame] = {1,2,3,4, 0,0,127,255, 0,0,2,0,
		'U','S','B','S',1,2,3,4,0,0,0,0,0};
	unsigned char usb2[] = {9,2,32,0,1,1,0,128,50,9,4,0,0,2,8,6,80,0,
		7,5,4,2,0,2,0,7,5,135,2,0,2,0};
	int i, j, count;

	disk(&p);
	assert(h11match(&p,&m) && m.in == 1 && m.out == 2);
	assert(!strcmp(m.driver->name, "storage.capacity.v1"));
	for(i = 0; i < 44; i++){
		changed = p;
		changed.length = i;
		assert(!h11match(&changed,&m));
	}
	count = 0;
	for(i = 0; i < H6Device+44; i++)
		for(j = 0; j <= 255; j++){
			changed = p;
			if(i < H6Device)
				changed.device[i] = j;
			else
				changed.config[i-H6Device] = j;
			if(h11match(&changed, &m)){
				assert(m.in > 0 && m.in < 16 && m.out > 0 && m.out < 16 && m.in != m.out);
				assert(!strcmp(m.driver->name, "storage.capacity.v1"));
			}
			count++;
		}
	assert(count == 15872);
	p.config[33] = 1;
	assert(!h11match(&p, &m));
	p.config[33] = 130;
	assert(!h11match(&p, &m));
	p.config[33] = 2;
	p.config[28] = 1;
	assert(!h11match(&p, &m));
	p.config[28] = 0;
	p.config[16] = 0x62;
	assert(!h11match(&p, &m));
	p.device[3] = 2;
	p.device[7] = 64;
	p.length = sizeof usb2;
	memcpy(p.config, usb2, sizeof usb2);
	assert(h11match(&p, &m) && m.in == 7 && m.out == 4);
	p.active = 2;
	assert(!h11match(&p, &m));
	for(i = 0; i < H11Frame; i++)
		assert(!h11decode(frame, i, &result));
	assert(!h11decode(frame, H11Frame+1, &result));
	assert(h11decode(frame, H11Frame, &result) && result.bytes == 16777216 && result.block == 512);
	for(i = 12; i < H11Frame; i++)
		for(j = 0; j < 8; j++){
			frame[i] ^= 1<<j;
			assert(!h11decode(frame, H11Frame, &result));
			frame[i] ^= 1<<j;
		}
	puts("TEST 15872 descriptor variations, prefixes, USB2, USB3 and status bits");
}

int
h8dedicated(void)
{
	scenario = getenv("H11_CASE");
	if(test("checks"))
		checks();
	if(test("exit"))
		fault = Fexit;
	if(test("corrupt"))
		fault = Fvalue;
	return !test("ordinary");
}

int
h8connect(int id)
{
	assert(!connected);
	connected = id;
	return !test("connect");
}

void
h8disconnect(void)
{
	assert(connected && !input && !output);
	printf("TEST probes=%d writes=%d reads=%d\n", probes, writes, reads);
	connected = 0;
}

int
h11snapshot(H11Probe *p)
{
	unsigned char mouse[] = {9,2,34,0,1,1,0,0xa0,50,9,4,0,0,1,3,1,2,0,
		9,33,17,1,0,1,34,52,0,7,5,129,3,4,0,8};

	assert(connected);
	probes++;
	disk(p);
	p->id = connected;
	if(test("hid")){
		p->device[3] = 2;
		p->device[7] = 64;
		p->length = sizeof mouse;
		memcpy(p->config, mouse, sizeof mouse);
	}
	if(test("unsupported"))
		p->config[14] = 255;
	if(test("vendor")){
		p->device[8] = 7;
		p->device[9] = 9;
	}
	if((test("changed") && probes >= 2) || (test("post") && probes >= 3) ||
	   (test("final") && probes >= 4))
		p->device[8]++;
	return !(test("unplug") && probes >= 3);
}

/* The HID transport is exercised by the real guest. Record delegation here. */
int
h8request(int id, int count, char *token, char **args, H8Review *review)
{
	assert(test("hid") && !id && !review && !writes && !input && !output);
	assert((count == 0 && !token && !args) || (count == 1 && token && args));
	printf("TEST hid-routes=%d\n", count);
	return 1;
}

int
h11open(int id, int ep, int out)
{
	assert(id == connected && connected && !test("hid"));
	if(out){
		assert(input && !output && ep == 2);
		if(test("openout"))
			return -1;
		output = 1;
		return 42;
	}
	assert(!input && !output && ep == 1);
	if(test("openin"))
		return -1;
	input = 1;
	return 41;
}

int
h8close(int fd)
{
	if(fd == 42){
		assert(output);
		output = 0;
		return !test("closeout");
	}
	assert(fd == 41 && input && !output);
	input = 0;
	return !test("closein");
}

unsigned
h11tag(void)
{
	return 0x04030201;
}

int
h11send(int fd, unsigned char *buf, int n)
{
	unsigned char expected[31] = {'U','S','B','C',1,2,3,4,8,0,0,0,128,0,10,37};

	assert(input && output && fd == 42 && n == 31 && writes < 2 && reads == 2*writes);
	expected[4] += writes++;
	assert(!memcmp(buf, expected, 31));
	memcpy(tag, buf+4, 4);
	return !test("write");
}

int
h11read(int fd, unsigned char *buf, int n)
{
	unsigned char data[] = {0,0,127,255,0,0,2,0};

	assert(input && output && fd == 41 && reads < 2*writes);
	if(!(reads++%2)){
		assert(n == 8);
		memcpy(buf, data, 8);
		if(test("saturated"))
			memset(buf, 255, 4);
		if(test("sector"))
			buf[7] = 1;
		if(test("zero"))
			memset(buf+4, 0, 4);
		if(test("large")){
			memset(buf, 255, 4);
			buf[3] = 254;
			buf[6] = 16;
		}
		return test("short") ? 7 : 8;
	}
	assert(n == 13);
	memset(buf, 0, n);
	memcpy(buf, "USBS", 4);
	memcpy(buf+4, tag, 4);
	if(test("retry-fail") || test("retry-tag") || (writes == 1 && test("retry"))){
		buf[8] = 8;
		buf[12] = 1;
	}
	if(test("tag") || test("retry-tag"))
		buf[4]++;
	if(test("signature"))
		buf[3]++;
	if(test("residue"))
		buf[8] = 2;
	if(test("phase"))
		buf[12] = 2;
	if(test("failed"))
		buf[12] = 1;
	return test("shortstatus") ? 12 : 13;
}
