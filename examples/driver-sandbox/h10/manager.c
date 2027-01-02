/* SPDX-License-Identifier: GPL-3.0-only */
/* One private process per port. Only the supervisor reads the terminal.
 * Each full-duplex channel carries at most one outstanding command. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <errno.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#define snprint snprintf
#define vsnprint vsnprintf
#endif
#include "h10.h"
#ifdef H33_RUNTIME
#include "../h33/h33.h"
#endif
#ifdef H17_RUNTIME
#include "../h17/h17.h"
#ifdef H18_RUNTIME
#include "../h18/h18.h"
#ifdef H23_RUNTIME
#include "../h23/h23.h"
#endif
#ifdef H22_RUNTIME
#include "../h19/h19.h"
#endif
#define Prefix "H18"
#define Fields 3
#define PortArgs "GROUP HUB PORT"
#else
#define Prefix "H17"
static int recovering;
#endif
#define Verb "guard"
#define Portmain h17guard
#else
#define Prefix "H10"
#define Verb "watch"
#define Portmain h9watch
#endif

#ifndef H18_RUNTIME
#define Fields 2
#define PortArgs "HUB PORT"
#endif

typedef struct Port Port;
struct Port {
	int hub, port, pid, fd, busy;
#ifdef H24_RUNTIME
	int isolation;
#endif
#ifdef H22_RUNTIME
	int replaced;
#endif
#ifdef H17_RUNTIME
	H17Stream stream;
#endif
};
static Port ports[H10Ports];
static int nports, slot, outputfailed;

int
h10slot(void)
{
	return slot;
}

/* Use one write for each complete tagged line, including H8 bindings. */
void
h10print(char *fmt, ...)
{
	char buf[H9Line];
	int n, m;
	va_list ap;

	n = snprint(buf, sizeof buf, Prefix "[%d] ", slot);
	va_start(ap, fmt);
	m = vsnprint(buf+n, sizeof buf-n, fmt, ap);
	va_end(ap);
	/* A retry of a partial line could interleave with another port.
	 * Remember the failure, but still drain and reap on shutdown. */
	if(m <= 0 || m >= (int)sizeof buf-n || write(1, buf, n+m) != n+m)
		outputfailed = 1;
}

int
h10done(void)
{
#ifdef H22_EXIT_TEST
	/* Test target only. Exit the original mouse broker after its
	 * first acknowledged command without running normal cleanup. */
	if(ports[slot-1].port == 2 && !h22replacement()){
		if(!h17print("H22_TEST broker-exit slot=%d\n", slot) || write(0, "+", 1) != 1)
			return 0;
		_exits("test broker loss");
	}
#endif
	return write(0, "+", 1) == 1;
}

/* Do not wait for a slow USB request on another channel. A single byte
 * is returned only after H9 has consumed a complete command. */
static int
reply(Port *p)
{
#ifdef H17_RUNTIME
	int result;
#else
	char c;
#endif
#ifdef H9_NATIVE
	int ready;
	Dir *d;
	char path[40];

	d = dirfstat(p->fd);
	if(!d)
		return -1;
	ready = d->length > 0;
	free(d);
	if(!ready){
		snprint(path, sizeof path, "#p/%d/status", p->pid);
		return access(path, AEXIST) < 0 ? -1 : 0;
	}
#else
	struct pollfd f;
	int n;

	f.fd = p->fd;
	f.events = POLLIN;
	n = poll(&f, 1, 0);
	if(n <= 0)
		return n;
#endif
#ifdef H17_RUNTIME
	result = h17receive(&p->stream, p->fd, p->busy);
	return result == 0 ? -1 : result;
#else
	return p->busy && read(p->fd, &c, 1) == 1 && c == '+' ? 1 : -1;
#endif
}

#ifdef H24_RUNTIME
/* Admission belongs to the supervisor's slot, not to a USB address or
 * broker process. A second isolate can veto an in-progress review. */
enum { Clear, Isolated, Resuming };

#ifdef H25_RUNTIME
/* Called synchronously while processing the port's private messages.
 * A threshold crossed during a pending review vetoes that review. */
int
h25hold(int i)
{
	if(ports[i].isolation == Isolated)
		return 0;
	ports[i].isolation = Isolated;
	return 1;
}
#endif

char*
h24isolation(int i)
{
	static char *states[] = {"clear", "held", "checking"};

	return states[ports[i].isolation];
}

static void
finishresume(Port *p, int replycode)
{
	int i;

	i = (int)(p-ports);
	if(replycode == H24Confirmed && p->isolation == Resuming &&
	   !outputfailed && h18allow(i)){
		p->isolation = Clear;
		h23port(i, H24Resume);
		h10print("H24_RESUMED slot=%d fresh-grant-required\n", i+1);
	}else{
		p->isolation = Isolated;
		h23port(i, H24Refused);
		h10print("H24_HELD slot=%d\n", i+1);
	}
}
#endif

static void
offline(Port *p)
{
	close(p->fd);
	p->fd = -1;
#ifdef H24_RUNTIME
	if(p->busy == H24Await)
		finishresume(p, -1);
#endif
#ifdef H18_RUNTIME
	h18lost((int)(p-ports));
#endif
	h10print("OFFLINE slot=%d\n", (int)(p-ports)+1);
}

#ifdef H22_RUNTIME
/* Never block the terminal waiting for a broker. The supervisor is the
 * only reader of its wait queue. #p reports the number of queued exits. */
static int
exited(void)
{
#ifdef H9_NATIVE
	char path[48];
	Dir *d;
	int ready;

	snprint(path, sizeof path, "#p/%d/wait", getpid());
	d = dirstat(path);
	if(!d)
		return 0;
	ready = d->length > 0;
	free(d);
	return ready ? waitpid() : 0;
#else
	int status;

	return waitpid(-1, &status, WNOHANG);
#endif
}

static void
collect(void)
{
	int pid, i;
	Port *p;

	while((pid = exited()) > 0){
		for(i = 0; i < nports; i++){
			p = ports+i;
			if(p->pid != pid)
				continue;
			if(p->fd >= 0)
				offline(p);
			p->pid = 0;
			h10print("H22_REAP slot=%d pid=%d idle=%d\n", i+1, pid,
				!p->busy && !p->stream.used);
			break;
		}
		if(i == nports)
			outputfailed = 1;
	}
}

int
h22replacement(void)
{
	return slot && ports[slot-1].replaced;
}
#endif

static void
refresh(void)
{
	Port *p;
	int r, i;

	for(p = ports; p < ports+nports; p++){
		if(p->fd < 0)
			continue;
		/* Drain a bounded burst, then service the next port. */
		for(i = 0; i < 16; i++){
			r = reply(p);
			if(r < 0)
				offline(p);
#ifdef H24_RUNTIME
			if(p->busy == H24Await && (r == 1 || r == H24Confirmed)){
				finishresume(p, r);
				r = 1;
			}
#endif
			if(r == 1){
				p->busy = 0;
				h10print("DONE slot=%d\n", (int)(p-ports)+1);
#ifdef H18_RUNTIME
				h18done((int)(p-ports));
#endif
			}
			if(r != 2)
				break;
		}
	}
#ifdef H22_RUNTIME
	collect();
#endif
#ifdef H17_RUNTIME
#ifndef H18_RUNTIME
	if(recovering == 1){
		for(p = ports; p < ports+nports; p++){
			if(p->fd < 0){
				recovering = -1;
				h10print("RECOVERY failed, quit required\n");
				return;
			}
			if(p->busy)
				return;
		}
		recovering = 0;
		h10print("RECOVERY complete ports=%d\n", nports);
	}
#endif
#endif
}

#ifdef H17_RUNTIME
#ifdef H18_RUNTIME
static int
unavailable(void)
{
	int i, mask;

	mask = 0;
	for(i = 0; i < nports; i++)
		if(ports[i].busy || ports[i].fd < 0)
			mask |= 1<<i;
	return mask;
}

static void
reviewports(int mask)
{
	int i;

	for(i = 0; i < nports; i++){
		if(!(mask & (1<<i)))
			continue;
		if(write(ports[i].fd, "recover\n", 8) != 8){
			offline(ports+i);
			break;
		}
		ports[i].busy = 1;
	}
}

static int
recover(char *id)
{
	reviewports(h18begin(id, unavailable()));
	return 1;
}
#else
/* Quiescent barrier. Each child discards unused permissions before
 * acknowledging. A lost participant closes dispatch until shutdown. */
static int
recover(void)
{
	Port *p;

	for(p = ports; p < ports+nports; p++)
		if(p->busy || p->fd < 0){
			h10print("DENIED recovery slot=%d unavailable\n", (int)(p-ports)+1);
			return 1;
		}
	recovering = 1;
	h10print("RECOVERY begin ports=%d\n", nports);
	for(p = ports; p < ports+nports; p++){
		if(write(p->fd, "recover\n", 8) != 8)
			offline(p);
		else
			p->busy = 1;
	}
	return 1;
}
#endif
#endif

/* Return zero in a child. Both startup and replacement children return
 * through the same broker entry point and the normal H2 exit checks. */
static int childfd;

static int
launch(int i)
{
	int pair[2], pid, j;
	Port *p;

	p = ports+i;
#ifdef H9_NATIVE
	if(pipe(pair) < 0)
		return -1;
	pid = rfork(RFPROC|RFFDG|RFNAMEG|RFNOTEG|RFREND);
#else
	if(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0)
		return -1;
	pid = fork();
#endif
	if(pid == 0){
		slot = i+1;
		close(pair[0]);
		for(j = 0; j < nports; j++)
			if(ports[j].pid > 0 && ports[j].fd >= 0)
				close(ports[j].fd);
		childfd = pair[1];
		return 0;
	}
	close(pair[1]);
	if(pid < 0){
		close(pair[0]);
		return -1;
	}
	/* Take ownership of the parent channel before marking the slot live. */
	p->fd = pair[0];
	p->pid = pid;
#ifdef H17_RUNTIME
	memset(&p->stream, 0, sizeof p->stream);
	p->stream.slot = i+1;
#endif
	h10print("START slot=%d hub=%d port=%d pid=%d\n", i+1, p->hub, p->port, pid);
	return pid;
}

static int
broker(char **argv)
{
	char *args[5];
	int input, ok;

#ifdef H9_NATIVE
	input = dup(childfd, 0);
#else
	input = dup2(childfd, 0);
#endif
	close(childfd);
	if(input < 0)
		return 0;
	args[0] = argv[0];
	args[1] = argv[1];
	args[2] = argv[Fields*slot];
	args[3] = argv[Fields*slot+1];
	args[4] = 0;
	ok = Portmain(4, args);
	close(input);
	return ok && !outputfailed;
}

#ifdef H22_RUNTIME
static int
replaceport(char *id)
{
	Port *p;
	int i, pid;

	if(id[0] < '1' || id[0] > '0'+nports || id[1]){
		h10print("DENIED replacement slot\n");
		return 1;
	}
	i = id[0]-'1';
	p = ports+i;
	if(outputfailed || p->pid || p->fd >= 0 || p->busy || p->stream.used ||
	   p->replaced || !h22eligible(i, unavailable())){
		h10print("DENIED replacement slot=%d unavailable\n", i+1);
		return 1;
	}
	if(!h22vacant(p->hub, p->port)){
		h10print("DENIED replacement slot=%d check-vacancy\n", i+1);
		return 1;
	}
	p->replaced = 1;
	pid = launch(i);
	if(pid == 0)
		return 0;
	if(pid < 0){
		p->replaced = 0;
		h10print("DENIED replacement slot=%d spawn\n", i+1);
		return 1;
	}
	h10print("H22_REPLACE slot=%d pid=%d\n", i+1, pid);
	reviewports(h22begin(i));
	return 1;
}
#endif

#ifdef H23_RUNTIME
char*
h23location(int i, int *hub, int *port)
{
	Port *p;

	p = ports+i;
	*hub = p->hub;
	*port = p->port;
	return p->fd < 0 ? "offline" : p->busy ? "busy" : "idle";
}

#endif
#ifdef H24_RUNTIME
static void
holdslot(int i)
{
	Port *p;

	p = ports+i;
	/* Never wait for a command already sent. No later user
	 * command may cross this channel until a fresh review. */
	if(p->isolation != Isolated)
		h23port(i, H24Isolate);
	p->isolation = Isolated;
	h10print("H24_ISOLATED slot=%d pending=%d\n", i+1, p->busy != 0);
}

#ifdef H33_RUNTIME
static void
holdport(char *arg)
{
	int hub, port, i;

	if(!h33coords(arg, &hub, &port)){
		h10print("DENIED use hold HUB PORT\n");
		return;
	}
	/* Match the supervisor's immutable, unique plan. Slots from a
	 * previous watch session may refer to different ports. */
	for(i = 0; i < nports; i++)
		if(ports[i].hub == hub && ports[i].port == port){
			holdslot(i);
			h10print("H33_HOLD hub=%d port=%d slot=%d\n", hub, port, i+1);
			h10print("H33_HELP Check health %d and history %d. After checking the device, request resume %d for fresh review.\n",
				i+1, i+1, i+1);
			return;
		}
	h10print("DENIED hold port outside this guard plan\n");
}
#endif

static void
isolation(char *arg, int resume)
{
	int i;
	Port *p;

	if(arg[0] != ' ' || arg[1] < '1' || arg[1] > '0'+nports || arg[2]){
		h10print("DENIED use %s SLOT\n", resume ? "resume" : "isolate");
		return;
	}
	i = arg[1]-'1';
	p = ports+i;
	if(!resume){
		holdslot(i);
		return;
	}
	if(outputfailed || p->isolation != Isolated || p->busy || p->fd < 0){
		h10print("DENIED resume slot=%d unavailable\n", i+1);
		return;
	}
	if(!h18allow(i))
		return;
	if(write(p->fd, "resume\n", 7) != 7){
		offline(p);
		return;
	}
	p->busy = H24Await;
	p->isolation = Resuming;
	h10print("H24_CHECK slot=%d\n", i+1);
}
#endif

static int
dispatch(char *s)
{
	int i, n;
	Port *p;

	if(!*s)
		return 1;
	if(!strcmp(s, "quit"))
		return 0;
	refresh();
#ifdef H24_RUNTIME
#ifdef H33_RUNTIME
	if(!strncmp(s, "hold", 4)){
		holdport(s+4);
		return 1;
	}
#endif
	if(!strncmp(s, "isolate", 7)){
		isolation(s+7, 0);
		return 1;
	}
	if(!strncmp(s, "resume", 6)){
		isolation(s+6, 1);
		return 1;
	}
#endif
#ifdef H23_RUNTIME
	if(h23command(s, nports))
		return 1;
#endif
	if(!strcmp(s, "status")){
		for(i = 0; i < nports; i++){
			p = &ports[i];
			h10print("PORT slot=%d hub=%d port=%d state=%s\n", i+1, p->hub, p->port,
				p->fd < 0 ? "offline" : p->busy ? "busy" : "idle");
#ifdef H18_RUNTIME
			h18status(i);
#ifdef H24_RUNTIME
			h10print("H24_PORT slot=%d isolation=%s\n", i+1, h24isolation(i));
#endif
#endif
		}
		return 1;
	}
#ifdef H17_RUNTIME
#ifdef H18_RUNTIME
#ifdef H22_RUNTIME
	if(!strncmp(s, "replace ", 8))
		return replaceport(s+8);
#endif
	if(!strncmp(s, "recover ", 8))
		return recover(s+8);
#else
	if(recovering){
		h10print("DENIED recovery\n");
		return 1;
	}
	if(!strcmp(s, "recover"))
		return recover();
#endif
	i = h17route(s);
	if(i < 0 || i >= nports || strlen(s) >= H9Line){
#else
	i = s[0]-'1';
	if(i < 0 || i >= nports || s[1] != ' ' ||
	   (strcmp(s+2, "status") && strcmp(s+2, "rescan") && strncmp(s+2, "run ", 4))){
#endif
		h10print("DENIED command\n");
		return 1;
	}
#ifdef H24_RUNTIME
	if(ports[i].isolation != Clear){
		h10print("DENIED slot=%d isolated\n", i+1);
		return 1;
	}
#endif
#ifdef H18_RUNTIME
	if(!h18allow(i))
		return 1;
#endif
	p = &ports[i];
	if(p->fd < 0 || p->busy){
		h10print("DENIED slot=%d %s\n", i+1, p->fd < 0 ? "offline" : "busy");
		return 1;
	}
#ifndef H17_RUNTIME
	s += 2;
#endif
	n = strlen(s);
	s[n++] = '\n';
	if(write(p->fd, s, n) != n)
		offline(p);
	else
		p->busy = 1;
	return 1;
}

static int
terminal(void)
{
	char buf[128], line[H9Line+2];
	int i, n, len, bad;

	len = bad = 0;
	for(;;){
#ifdef H17_RUNTIME
		if(outputfailed)
			return 0;
#endif
		n = h9input(buf, sizeof buf);
		if(n < 0)
			return n == -1;
		refresh();
		for(i = 0; i < n; i++){
			if(buf[i] == '\n'){
				line[len] = 0;
				if(bad)
					h10print("DENIED line\n");
				else if(!dispatch(line))
					return 1;
				len = bad = 0;
			}else if(buf[i] < ' ' || buf[i] > '~' || len == H9Line+1)
				bad = 1;
			else if(!bad)
				line[len++] = buf[i];
		}
#ifdef H21_RUNTIME
		/* After notices and terminal commands, service every eligible
		 * group. Never wait here for a worker or a sibling group. */
		for(i = 1; i <= H10Ports && !outputfailed; i++)
			reviewports(h21automatic(i, unavailable()));
#endif
	}
}

/* The original process owns all port children. Each child in turn owns
 * its own H7 workers, so no waiter can consume a sibling's receipts. */
#ifdef H17_RUNTIME
/* The child has exited and all sibling copies are closed. Publish its
 * final messages, including any result outstanding at quit or EOF. */
static int
drain(Port *p)
{
	int r;

	if(p->fd < 0)
		return 0;
	while((r = h17receive(&p->stream, p->fd, p->busy)) > 0){
#ifdef H24_RUNTIME
		/* Shutdown can collect a final review without reopening. */
		if(r == H24Confirmed)
			r = 1;
#endif
		if(r == 1)
			p->busy = 0;
	}
	return r == 0 && !p->busy;
}
#endif

static int
reap(void)
{
	int pid, i, ok;
#ifdef H9_NATIVE
	Waitmsg *w;

	w = wait();
	if(!w)
		return 0;
	pid = w->pid;
	ok = !w->msg[0];
	free(w);
#else
	int status;

	do
		pid = wait(&status);
	while(pid < 0 && errno == EINTR);
	ok = pid > 0 && WIFEXITED(status) && !WEXITSTATUS(status);
#endif
	for(i = 0; i < nports; i++){
		if(ports[i].pid == pid){
			ports[i].pid = 0;
#ifdef H17_RUNTIME
			if(!drain(ports+i))
				ok = 0;
#endif
			h10print("EXIT slot=%d ok=%d\n", i+1, ok);
			return ok;
		}
	}
	return 0;
}

#ifdef H19_RUNTIME
#include "../h19/h19.h"
#define MinPorts 1
int
h19manage(int argc, char **argv)
#else
#define MinPorts 2
int
h3main(int argc, char **argv)
#endif
{
	int i, j, ok, started, live;
	Port *p;

	if(argc < 2+MinPorts*Fields || argc > 2+Fields*H10Ports || (argc-2)%Fields ||
	   strcmp(argv[1], Verb) || !h8dedicated())
		goto invalid;
	nports = (argc-2)/Fields;
	for(i = 0; i < nports; i++){
		p = &ports[i];
		p->hub = h6address(argv[Fields*(i+1)]);
		p->port = h6address(argv[Fields*(i+1)+1]);
		if(!p->hub || !p->port)
			goto invalid;
#ifdef H18_RUNTIME
		if(!h18assign(i, argv[2+Fields*i], p->hub, p->port))
			goto invalid;
#endif
		for(j = 0; j < i; j++)
			if(p->hub == ports[j].hub && p->port == ports[j].port)
				goto invalid;
	}
	if(!h10hold()){
		h10print("DENIED registry\n");
		return 0;
	}
	for(i = 0; i < nports; i++)
		if(launch(i) <= 0)
			break;
	started = i;
	ok = started == nports && terminal();
	if(slot)
		return broker(argv);
#ifdef H17_RUNTIME
#ifdef H18_RUNTIME
	if(!h18finished())
#else
	if(recovering)
#endif
		ok = 0;
#endif
	/* Keep the channels open for the last outstanding replies. */
	live = 0;
	for(i = 0; i < started; i++){
		if(ports[i].pid > 0)
			live++;
		if(ports[i].fd < 0 || write(ports[i].fd, "quit\n", 5) != 5)
			ok = 0;
	}
	for(i = 0; i < live; i++)
		if(!reap())
			ok = 0;
	for(i = 0; i < started; i++)
		if(ports[i].fd >= 0)
			close(ports[i].fd);
	if(!h4unlock() || outputfailed)
		ok = 0;
	h10print("STOP ports=%d ok=%d\n", started, ok);
	return ok && !outputfailed;
invalid:
	h10print("DENIED use " Verb " " PortArgs " " PortArgs " ... in dedicated USB guest\n");
	return 0;
}
