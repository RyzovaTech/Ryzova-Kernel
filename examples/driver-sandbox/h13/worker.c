/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#endif
#include "h13.h"

#ifdef H13_HOST_TEST
int h12worker(unsigned);
#else
int fault;
#endif

static int
sendmsg13(int type, unsigned value)
{
	H13Byte msg[5];

	msg[0] = type;
	h13put(msg+1, value);
	return h2send(0, msg, sizeof msg);
}

int
h13fetch(int type, unsigned lba, H13Byte *out)
{
	H13Byte ack;

	if(!sendmsg13(type, lba))
		return 0;
	if(type == H13Meta)
		return h2recv(0, out, H13Sector);
	return h2recv(0, &ack, 1) && ack == H13Data;
}

int
h2worker(unsigned kind)
{
	H13Byte args[H13Args], rows[H13Entries*H13Row];
	char path[H13Path];
	H14Slice slice;
	unsigned value;
	int op, result;

#ifdef H13_HOST_TEST
	if(kind != H13FS)
		return h12worker(kind);
#endif
	if(kind != H13FS || !h2isolate() || !h2send(0, (H13Byte*)"h14ok", H2Ready) ||
	   !h2recv(0, args, sizeof args))
		return 0;
	op = args[0];
	slice.blocks = h13get(args+1);
	slice.base = h13get(args+5);
	slice.bits = args[9];
	slice.type = 0;
	if(op < H13List || op > H13Hex || !slice.blocks || args[H13Args-1] ||
	   !h13path(path, (char*)args+H14PathOffset))
		return 0;
#ifdef H13_HOST_TEST
	if(fault == Fexit)
		return 0;
	if(fault == Ftag)
		return sendmsg13(H13Meta, slice.blocks);
	if(fault == Fshort)
		return sendmsg13(H13File, 512);
	if(fault == Fkind)
		return sendmsg13(H13Directory, H13Entries+1);
#endif
	value = 0;
	result = h13parse(op, path, &slice, rows, &value);
	if(!result)
		return sendmsg13(H13Deny, 0);
#ifdef H13_HOST_TEST
	if(fault == Fvalue)
		rows[0] = 27;
#endif
	if(!sendmsg13(result, value))
		return 0;
	return result != H13Directory || !value || h2send(0, rows, value*H13Row);
}
