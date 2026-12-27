/* SPDX-License-Identifier: GPL-3.0-only */
/* Deterministic USB simulation. Worker processes use the real H2 adapter. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../h12.h"

static char *scenario;
#ifdef H13_HOST_TEST
int h13testread(unsigned, unsigned char*, int);
void h13testfault(char*);
unsigned h13testblocks(void);
#endif
static int connected, input, output, ticks, probes, reads, sizes, phase, transfers;
static unsigned sector, lba, amount, tag;
static unsigned char op;

static int
test(char *s)
{
	return scenario && !strcmp(scenario, s);
}

static unsigned
diskblocks(void)
{
	if(test("max"))
		return 0xffffffffU;
#ifdef H13_HOST_TEST
	return h13testblocks();
#else
	return 32768U;
#endif
}

static void
statusbits(void)
{
	unsigned char hdr[6] = {1,2,3,4,0,16};
	unsigned char csw[13] = {'U','S','B','S',1,2,3,4,0,0,0,0,0};
	unsigned i, bit;

	for(i = 0; i < 65536; i++){
		hdr[4] = i;
		hdr[5] = i>>8;
		assert(h12valid(hdr, csw) == (i <= 4096 && !(i%512) ? (int)i : 0));
	}
	hdr[4] = 0;
	hdr[5] = 2;
	for(i = 0; i < 13; i++)
		for(bit = 1; bit < 256; bit <<= 1){
			csw[i] ^= bit;
			assert(!h12valid(hdr, csw));
			csw[i] ^= bit;
		}
	puts("TEST lengths=65536 bits=104");
}

int
h8dedicated(void)
{
	scenario = getenv("H12_CASE");
	if(test("bits"))
		statusbits();
	sector = test("4k") ? 4096 : test("2k") ? 2048 : 512;
	if(test("corrupt"))
		fault = Fvalue;
	if(test("exit"))
		fault = Fexit;
#ifdef H13_HOST_TEST
	h13testfault(scenario);
#endif
	return !test("normal");
}

int
h9input(char *buf, int n)
{
	int c, i;

	if(ticks++ < 4)
		return 0;
	if(test("input"))
		return -2;
	for(i = 0; i < n;){
		c = getchar();
		if(c == EOF)
			return i ? i : -1;
		buf[i++] = c;
		if(c == '\n' || test("split"))
			break;
	}
	return i;
}

int
h9find(int hub, int port)
{
	assert(!connected && hub == 2 && port == 3);
	return test("empty") ? 0 : test("ambiguous") ? -1 : 5;
}

int
h9here(int id, int hub, int port)
{
	assert(connected && id == 5 && hub == 2 && port == 3);
	return !(test("moved") && transfers && !input);
}

void
h9ticket(char *buf, int generation)
{
	snprintf(buf, H9Ticket, "ok-%d", generation);
}

int
h8connect(int id)
{
	assert(!connected && id == 5);
	connected = 1;
	return !test("busy");
}

void
h8disconnect(void)
{
	assert(connected && !input && !output);
	printf("TEST sizes=%d reads=%d\n", sizes, reads);
	connected = phase = ticks = 0;
}

int
h11snapshot(H11Probe *p)
{
	unsigned char d[] = {18,1,0,3,0,0,0,9,0xf4,0x46,1,0,0,0,1,2,3,1};
	unsigned char c[] = {9,2,44,0,1,1,6,0xc0,0,9,4,0,0,2,8,6,80,0,
		7,5,129,2,0,4,0,6,48,15,0,0,0,7,5,2,2,0,4,0,6,48,15,0,0,0};

	assert(connected);
	p->id = 5;
	p->length = sizeof c;
	p->active = 1;
	memcpy(p->device, d, sizeof d);
	memcpy(p->config, c, sizeof c);
	if(test("unsupported"))
		p->config[16] = 98;
	if(test("changed") && probes)
		p->device[8]++;
	if(test("final") && transfers && !input)
		p->device[9]++;
	probes++;
	return 1;
}

int
h8request(int id, int count, char *token, char **args, H8Review *review)
{
	(void)id; (void)count; (void)token; (void)args; (void)review;
	abort();
}

int
h11open(int id, int ep, int out)
{
	assert(connected && id == 5);
	if(out){
		assert(input && !output && ep == 2);
		if(sizes && test("openout"))
			return -1;
		output = 1;
		return 42;
	}
	assert(!input && !output && ep == 1);
	if(sizes && test("openin"))
		return -1;
	input = 1;
	return 41;
}

int
h8close(int fd)
{
	assert(input);
	if(fd == 42){
		assert(output);
		output = 0;
		return !(reads && test("closeout"));
	}
	assert(!output && fd == 41);
	input = phase = 0;
	return !(reads && test("closein"));
}

unsigned
h11tag(void)
{
	return ++tag;
}

static unsigned
number(unsigned char *b)
{
	return ((unsigned)b[0]<<24) | (b[1]<<16) | (b[2]<<8) | b[3];
}

int
h11send(int fd, unsigned char *b, int n)
{
	unsigned char expected[31] = {'U','S','B','C',0,0,0,0,8,0,0,0,128,0,10,0x25};

	assert(connected && input && output && fd == 42 && n == 31 && !phase);
	expected[4] = tag;
	expected[5] = tag>>8;
	expected[6] = tag>>16;
	expected[7] = tag>>24;
	op = b[15];
	if(op == 0x28){
		lba = number(b+17);
		amount = b[23]*sector;
		assert(b[23] && amount <= H12Max && sector != 2048);
		assert((unsigned long long)lba+b[23] <= diskblocks());
#ifdef H13_HOST_TEST
		assert(sizes && b[23] == 1);
#else
		assert(sizes > reads);
#endif
		expected[8] = amount;
		expected[9] = amount>>8;
		expected[15] = op;
		memcpy(expected+17, b+17, 4);
		expected[23] = b[23];
		reads++;
		printf("TEST READ lba=%u count=%u\n", lba, b[23]);
	}else
		sizes++;
	assert(!memcmp(b, expected, 31));
	phase = 1;
	return !(op == 0x28 && test("send"));
}

int
h11read(int fd, unsigned char *b, int n)
{
	unsigned char status[13] = {'U','S','B','S',0,0,0,0,0,0,0,0,0};
	unsigned last;
	int i;

	assert(connected && input && output && fd == 41 && (phase == 1 || phase == 2));
	if(phase++ == 1){
		if(op == 0x25){
			assert(n == 8);
			last = diskblocks()-1;
			for(i = 0; i < 4; i++){
				b[i] = last>>(24-8*i);
				b[4+i] = sector>>(24-8*i);
			}
			return test("capacity") ? 7 : n;
		}
		assert((unsigned)n == amount);
#ifdef H13_HOST_TEST
		if(!h13testread(lba, b, n))
			return -1;
#else
		for(i = 0; i < n; i++)
			b[i] = lba+i;
#endif
		if(test("disconnect") && reads == 1)
			return -1;
		return test("short") ? n-1 : n;
	}
	assert(n == 13);
	status[4] = tag;
	status[5] = tag>>8;
	status[6] = tag>>16;
	status[7] = tag>>24;
	memcpy(b, status, n);
	if(op == 0x28){
		transfers++;
		if(test("signature")) b[0]++;
		if(test("tag")) b[4]++;
		if(test("residue")) b[8]++;
		if(test("failure")) b[12] = 1;
		if(test("phase")) b[12] = 2;
		if(test("shortstatus")) return 12;
	}
	return n;
}
