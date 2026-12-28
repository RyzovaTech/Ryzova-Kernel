/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#include <unistd.h>
#include <stdio.h>
#include <stdarg.h>
#define snprint snprintf
#define vsnprint vsnprintf
#endif
#include "h17.h"
#ifdef H18_RUNTIME
#include "../h18/h18.h"
#ifdef H23_RUNTIME
#include "../h23/h23.h"
#endif
#define Tag "H18["
#else
#define Tag "H17["
#endif

/* Route only complete verbs and single-digit slots. The child validates
 * the whole line and checks its own slot again before touching a grant. */
int
h17route(char *s)
{
	char *p;
	int id;

	p = strchr(s, ' ');
	if(!p || p[1] < '1' || p[1] > '0'+H10Ports)
		return -1;
	id = p[1]-'1';
	if(!strncmp(s, "status ", 7) && !p[2]){
		*p = 0;
		return id;
	}
	if(p[2] != ' ' || !p[3])
		return -1;
	if(!strncmp(s, "grant ", 6) || !strncmp(s, "run ", 4) ||
	   !strncmp(s, "restart ", 8) || !strncmp(s, "revoke ", 7))
		return id;
	return -1;
}

/* Only the supervisor writes tagged lines to the terminal. A single
 * write per child was insufficient on the guest serial console. */
int
h17print(char *fmt, ...)
{
	char buf[H9Line];
	int n, m;
	va_list ap;

	n = snprint(buf, sizeof buf, Tag "%d] ", h10slot());
	va_start(ap, fmt);
	m = vsnprint(buf+n, sizeof buf-n, fmt, ap);
	va_end(ap);
	return m > 0 && m < (int)sizeof buf-n && buf[n+m-1] == '\n' &&
		write(0, buf, n+m) == n+m;
}

/* A private port stream contains newline-terminated tagged reports
 * and single '+' command acknowledgements between reports. Reads may
 * split or combine writes. Never publish half a report, or treat a '+'
 * within it as permission to send the next command.
 * Return -1 on error, 0 at EOF, 1 for an ACK and 2 for output only.
 * H24 also returns H24Confirmed for a successful resume review. */
int
h17receive(H17Stream *s, int fd, int busy)
{
	char buf[H9Line];
	int n, i, ack;

	n = read(fd, buf, sizeof buf);
	if(n <= 0)
		return n == 0 && !s->used ? 0 : -1;
	ack = 0;
	for(i = 0; i < n; i++){
#ifdef H18_RUNTIME
#ifdef H23_RUNTIME
		/* Port identity comes from the channel, never from text. */
		if(!s->used && (unsigned char)buf[i] >= H23Wire){
			int event;

			event = (unsigned char)buf[i]-H23Wire;
			if(event > H23Success)
				return -1;
			h23port(s->slot-1, event);
			continue;
		}
#endif
		/* A detach is a control byte only at a record boundary. */
		if(!s->used && buf[i] == '!'){
			h18detach(s->slot-1);
			continue;
		}
#endif
#ifdef H24_RUNTIME
		/* A positive review is a distinct ACK, valid only for the
		 * pending review on this channel, never inside a report. */
		if(!s->used && buf[i] == '='){
			if(busy != H24Await || ack)
				return -1;
			ack = H24Confirmed;
			continue;
		}
#endif
		if(!s->used && buf[i] == '+'){
			if(!busy || ack)
				return -1;
			ack = 1;
			continue;
		}
		if(s->used == H9Line || (buf[i] != '\n' && (buf[i] < ' ' || buf[i] > '~')))
			return -1;
		s->line[s->used++] = buf[i];
		if(buf[i] == '\n'){
			if(s->used < 8 || memcmp(s->line, Tag, 4) ||
			   s->line[4] != '0'+s->slot || s->line[5] != ']' || s->line[6] != ' ' ||
			   write(1, s->line, s->used) != s->used)
				return -1;
			s->used = 0;
		}
	}
	return ack ? ack : 2;
}
