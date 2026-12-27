/* SPDX-License-Identifier: GPL-3.0-only */
/* Linux test transport for the shared broker and worker state machines.
 * No Plan 9 namespace or device masking is emulated here. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#include "h2.h"

static int children[H2Slots], timeouts;
static int inherited = 77;

static int
slot(int pid)
{
	int i;

	for(i = 0; i < H2Slots; i++)
		if(children[i] == pid)
			return i;
	return -1;
}

int
h2start(unsigned kind, int *fd)
{
	int p[2], pid, linkfd, index;
	char mode[3] = {'0', '0', 0};
	struct timeval tv = {H2Deadline/1000, (H2Deadline%1000)*1000};

	index = slot(0);
	if(index < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, p) < 0)
		return -1;
	if(setsockopt(p[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) < 0 ||
	   setsockopt(p[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) < 0){
		close(p[0]);
		close(p[1]);
		return -1;
	}
	mode[0] += kind;
#ifdef H2_TEST
	mode[1] += fault;
#endif
	pid = fork();
	if(pid == 0){
		close(p[0]);
		linkfd = dup2(p[1], 0);
		if(linkfd < 0)
			_exit(2);
		if(close_range(1, ~0U, 0) == 0)
			execle("/proc/self/exe", "h2lab", "worker", mode, (char*)0, (char*[]){NULL});
		close(linkfd);
		_exit(3);
	}
	close(p[1]);
	if(pid < 0){
		close(p[0]);
		return -1;
	}
	*fd = p[0];
	children[index] = pid;
	return pid;
}

int
h2isolate(void)
{
	return fcntl(inherited, F_GETFD) == -1 && errno == EBADF &&
		getenv("H2_PARENT") == NULL && fcntl(0, F_GETFD) >= 0;
}

int
h2stop(int pid, int fd)
{
	int status, r, index;

	index = slot(pid);
	if(pid <= 0 || index < 0)
		return 0;
	kill(pid, SIGKILL);
	close(fd);
	do
		r = waitpid(pid, &status, 0);
	while(r < 0 && errno == EINTR);
	if(r == pid)
		children[index] = 0;
	return r == pid;
}

int
h2send(int fd, unsigned char *data, int n)
{
	/* Deliberately split writes to exercise stream framing. */
	if(n <= 0 || write(fd, data, 1) != 1)
		return 0;
	/* A one-byte ACK is complete. The peer can already have exited. */
	return n == 1 || write(fd, data+1, n-1) == n-1;
}

int
h2recv(int fd, unsigned char *data, int n)
{
	int done, got;

	for(done = 0; done < n; done += got){
		got = read(fd, data+done, n-done);
		if(got <= 0){
			if(got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
				timeouts++;
			return 0;
		}
	}
	return 1;
}

void
h2failed(int step)
{
	fprintf(stderr, "H2 check failed at step %d\n", step);
}

void
h2say(char *s)
{
	puts(s);
}

#ifdef H2_TEST
void
h2stall(void)
{
	pause();
}
#endif

static int
run(int argc, char **argv)
{
	int status, i;
#ifdef H3_BROKER
	if(!h3main(argc, argv))
		return 1;
#else
	H2Event e;

	if(argc == 3 && (!strcmp(argv[1], "mouse") || !strcmp(argv[1], "keyboard"))){
		if(!h2fixture(argv[1][0] == 'm' ? Pointer : Keyboard, argv[2], &e))
			return 1;
		if(e.profile == Pointer)
			printf("fixture buttons=%d dx=%d dy=%d\n", e.a, e.b, e.c);
		else
			printf("fixture keys=%d modifiers=%d\n", e.a, e.b);
		return 0;
	}
	if(argc != 1 || !h2checks())
		return 1;
#endif
	for(i = 0; i < H2Slots; i++)
		if(children[i])
			return 1;
	if(waitpid(-1, &status, WNOHANG) != -1 || errno != ECHILD ||
	   fcntl(inherited, F_GETFD) < 0 || !getenv("H2_PARENT"))
		return 1;
#ifdef H2_TEST
	if(timeouts != (argc == 1))
		return 1;
#endif
#ifdef H3_BROKER
	puts("H3 HOST PASS workers=0 auto-bind=no");
#else
	puts("H2 HOST PASS transport=linux namespace=untested hardware-verified=no");
#endif
	return 0;
}

int
main(int argc, char **argv)
{
	int fd, sentinel, rc;

	signal(SIGPIPE, SIG_IGN);
	if(argc == 3 && !strcmp(argv[1], "worker") && strlen(argv[2]) == 2){
#ifdef H2_TEST
		fault = argv[2][1]-'0';
#endif
		alarm(12);
		return !h2worker(argv[2][0]-'0');
	}
	fd = open("/dev/null", O_RDONLY);
	if(fd < 0)
		return 1;
	sentinel = dup2(fd, inherited);
	if(fd != inherited)
		close(fd);
	if(sentinel < 0)
		return 1;
	rc = setenv("H2_PARENT", "parent", 1) < 0 ? 1 : run(argc, argv);
	close(sentinel);
	return rc;
}
