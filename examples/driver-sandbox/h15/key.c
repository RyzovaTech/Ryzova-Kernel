/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#endif
#include "h15.h"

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
