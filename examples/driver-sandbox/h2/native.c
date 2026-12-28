/* SPDX-License-Identifier: GPL-3.0-only */
/* Ryzova user-space adapter. The test executable runs as its own worker. */
#include <u.h>
#include <libc.h>
#include "h2.h"
#ifdef H17_RUNTIME
#include "../h17/h17.h"
#ifdef H23_RUNTIME
#include "../h23/h23.h"
#endif
#endif
#ifdef H11_RUNTIME
#include "../h11/h11.h"
#ifdef H12_RUNTIME
#include "../h12/h12.h"
#ifdef H13_RUNTIME
#include "../h13/h13.h"
#endif
#endif
#endif

#ifdef H2_QEMU
int h2mouse(char*);
#endif

typedef struct Child Child;
struct Child {
	int pid, control, reaped;
};
static Child children[H2Slots];
static int unaccounted;

static Child*
child(int pid)
{
	int i;

	for(i = 0; i < H2Slots; i++)
		if(children[i].pid == pid)
			return &children[i];
	return nil;
}

static int inworker;
static volatile int interrupted, timeouts;

static int
note(void *unused, char *s)
{
	USED(unused);
	if(!strcmp(s, "alarm"))
		timeouts++;
	else if(strcmp(s, "sys: write on closed pipe"))
		return 0;
	interrupted = 1;
	return 1;
}

static int
finishio(long got, long wanted)
{
	if(!inworker)
		alarm(0);
	return !interrupted && got == wanted;
}

int
h2send(int fd, unsigned char *data, int n)
{
	interrupted = 0;
	if(!inworker)
		alarm(H2Deadline);
	return finishio(write(fd, data, n), n);
}

int
h2recv(int fd, unsigned char *data, int n)
{
	interrupted = 0;
	if(!inworker)
		alarm(H2Deadline);
	return finishio(readn(fd, data, n), n);
}

#include "isolate9.h"

#ifdef H9_RUNTIME
/* A watch timeout is a polling tick. EOF ends the foreground command. */
int
h9input(char *buf, int size)
{
	int n, before;

	before = timeouts;
	alarm(250);
	n = read(0, buf, size);
	alarm(0);
	if(n > 0)
		return n;
	if(n < 0 && before != timeouts)
		return 0;
	return n == 0 ? -1 : -2;
}
#endif

#ifdef H2_QEMU
/* An alarm must discard even a concurrent successful read. */
int
h2readusb(int fd, uchar *buf, int size)
{
	int n, before;

	before = timeouts;
	interrupted = 0;
	alarm(5000);
	n = read(fd, buf, size);
	alarm(0);
	if(before != timeouts){
#ifdef H17_RUNTIME
#ifdef H23_RUNTIME
		h23send(H23Timeout);
#endif
		h17print("H2_USB_TIMEOUT\n");
#else
		print("H2_USB_TIMEOUT\n");
#endif
	}
	return interrupted ? -1 : n;
}
#endif

int
h2start(unsigned kind, int *fd)
{
	char name[48], mode[3];
	int p[2], pid;
	Child *c;

	c = child(0);
	if(unaccounted || c == nil || pipe(p) < 0)
		return -1;
	mode[0] = '0'+kind;
	mode[1] = '0';
#ifdef H2_TEST
	mode[1] += fault;
#endif
	mode[2] = 0;
	pid = rfork(RFPROC|RFFDG|RFNAMEG|RFCENVG|RFNOTEG|RFREND);
	if(pid == 0){
		close(p[0]);
		if(dup(p[1], 0) != 0)
			_exits("pipe");
		/* Only a fixed lab binary in the trusted build directory. */
#ifdef H5_RUNTIME
#ifdef H7_RUNTIME
#ifdef H11_RUNTIME
#ifdef H12_RUNTIME
#ifdef H13_RUNTIME
		if(kind == H13FS){
			execl("./h13worker", "h13worker", "worker", mode, nil);
			_exits("exec");
		}
#endif
		if(kind == H12Read){
			execl("./h12worker", "h12worker", "worker", mode, nil);
			_exits("exec");
		}
#endif
		if(kind == H11Disk){
			execl("./h11worker", "h11worker", "worker", mode, nil);
			_exits("exec");
		}
#endif
		execl("./h7worker", "h7worker", "worker", mode, nil);
#else
		execl("./h5worker", "h5worker", "worker", mode, nil);
#endif
#else
		execl("./h2lab", "h2lab", "worker", mode, nil);
#endif
		_exits("exec");
	}
	close(p[1]);
	if(pid < 0){
		close(p[0]);
		return -1;
	}
	snprint(name, sizeof name, "#p/%d/ctl", pid);
	c->pid = pid;
	c->reaped = 0;
	c->control = open(name, OWRITE|OCEXEC);
	if(c->control < 0){
		h2stop(pid, p[0]);
		return -1;
	}
	*fd = p[0];
	return pid;
}

int
h2stop(int pid, int fd)
{
	Waitmsg *w;
	Child *c, *done;

	/* wait() may deliver an earlier sibling exit first. Keep each receipt
	 * until its owner drops that channel. This broker owns all children. */
	c = child(pid);
	if(pid <= 0 || c == nil)
		return 0;
	interrupted = 0;
	alarm(H2Deadline);
	if(c->control >= 0){
		if(!c->reaped)
			write(c->control, "kill", 4);
		close(c->control);
		c->control = -1;
	}
	close(fd);
	while(!c->reaped && !interrupted){
		w = wait();
		if(w == nil)
			break;
		done = child(w->pid);
		free(w);
		if(done == nil || done->reaped){
			unaccounted = 1;
			break;
		}
		done->reaped = 1;
	}
	alarm(0);
	if(!c->reaped){
		unaccounted = 1;
		return 0;
	}
	c->pid = 0;
	return 1;
}

void
h2failed(int step)
{
	fprint(2, "H2 check failed at step %d\n", step);
}

void
h2say(char *s)
{
	print("%s\n", s);
}

#ifdef H2_TEST
void
h2stall(void)
{
	sleep(4*H2Deadline);
}
#endif

void
main(int argc, char **argv)
{
#ifdef H3_BROKER
	int i;

	if(!atnotify(note, 1) || !h3main(argc, argv) || unaccounted)
		sysfatal("H3 broker rejected");
#ifdef H5_RUNTIME
#ifndef H9_RUNTIME
	if(timeouts != (argc == 1))
		sysfatal("unexpected H5 timeout count");
#endif
#endif
	for(i = 0; i < H2Slots; i++)
		if(children[i].pid)
			sysfatal("H3 worker left over");
#ifdef H17_RUNTIME
	/* The supervisor alone reports success after joining every port. */
	if(h10slot())
		exits(nil);
#endif
	print("H3 NATIVE PASS workers=0 auto-bind=no\n");
	exits(nil);
#else
#ifndef H2_QEMU
	char *s;
#ifndef H5_RUNTIME
	int p[2];
	H2Event e;
#endif

	if(argc == 3 && strcmp(argv[1], "worker") == 0){
		s = argv[2];
#ifdef H13_CHILD
		if(strlen(s) != 2 || s[0] != '5')
#else
#ifdef H12_CHILD
		if(strlen(s) != 2 || s[0] != '4')
#else
#ifdef H11_CHILD
		if(strlen(s) != 2 || s[0] != '3')
#else
		if(strlen(s) != 2 || (s[0] != '1' && s[0] != '2'))
#endif
#endif
#endif
			_exits("profile");
#ifdef H2_TEST
		if(s[1] < '0' || s[1] > '0'+Fshort)
			_exits("test");
		fault = s[1]-'0';
#else
		if(s[1] != '0')
			_exits("mode");
#endif
		inworker = 1;
		alarm(8*H2Deadline);
		_exits(h2worker(s[0]-'0') ? nil : "worker");
	}
#endif
#ifdef H5_RUNTIME
	sysfatal("H5 worker requires a broker");
#else
	if(!atnotify(note, 1))
		sysfatal("H2 note setup");
#ifdef H2_QEMU
	if(argc == 3 && !strcmp(argv[1], "qemu-mouse")){
		if(!h2mouse(argv[2]))
			sysfatal("H2 QEMU mouse rejected");
		print("H2_USB_CLOSED\n");
		exits(nil);
	}
	sysfatal("usage: ./h2usb qemu-mouse ID");
#else
	if(argc == 3 && (!strcmp(argv[1], "mouse") || !strcmp(argv[1], "keyboard"))){
		if(!h2fixture(argv[1][0] == 'm' ? Pointer : Keyboard, argv[2], &e))
			sysfatal("H2 fixture rejected");
		if(e.profile == Pointer)
			print("fixture buttons=%d dx=%d dy=%d\n", e.a, e.b, e.c);
		else
			print("fixture keys=%d modifiers=%d\n", e.a, e.b);
		exits(nil);
	}
	if(argc != 1)
		sysfatal("usage: ./h2lab [mouse|keyboard HEX]");
	if(access("#c/drivers", AEXIST) < 0 || access("./h2lab", AEXIST) < 0)
		sysfatal("missing parent controls");
	if(!h2checks())
		sysfatal("H2 checks failed");
#ifdef H2_TEST
	if(timeouts != 1)
		sysfatal("expected a single worker timeout");
#endif
	if(access("#c/drivers", AEXIST) < 0 || pipe(p) < 0)
		sysfatal("parent context changed");
	close(p[0]);
	close(p[1]);
	print("H2 NATIVE PASS fixtures-only hardware-verified=no auto-bind=no\n");
	exits(nil);
#endif
#endif
#endif
}
