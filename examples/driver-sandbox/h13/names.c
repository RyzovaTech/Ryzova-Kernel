/* SPDX-License-Identifier: GPL-3.0-only */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <string.h>
#endif
#include "h13.h"

unsigned
h13get(H13Byte *s)
{
	return s[0] | (s[1]<<8) | (s[2]<<16) | ((unsigned)s[3]<<24);
}

void
h13put(H13Byte *s, unsigned n)
{
	int i;

	for(i = 0; i < 4; i++)
		s[i] = n>>(8*i);
}

/* A deliberately small, printable DOS short-name alphabet. */
int
h13name(char *name)
{
	int base, ext, dot, c;

	base = ext = dot = 0;
	for(; *name; name++){
		c = *name;
		if(c == '.'){
			if(dot || !base)
				return 0;
			dot = 1;
		}else{
			if(!(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
			   c != '-' && c != '_' && c != '~')
				return 0;
			if(dot)
				ext++;
			else
				base++;
		}
	}
	return base && base <= 8 && (!dot || (ext && ext <= 3));
}

int
h13path(char *out, char *s)
{
	char *part, *p;
	int count;

	if(!s || s[0] != '/' || strlen(s) >= H13Path)
		return 0;
	strcpy(out, s);
	if(!s[1])
		return 1;
	count = 0;
	part = out+1;
	for(p = part; ; p++){
		if(*p >= 'a' && *p <= 'z')
			*p += 'A'-'a';
		if(!*p || *p == '/'){
			if(++count > H13Depth)
				return 0;
			if(!*p)
				return h13name(part);
			*p = 0;
			if(!h13name(part))
				return 0;
			*p = '/';
			part = p+1;
		}
	}
}

int
h13op(char *s)
{
	if(!strcmp(s, "ls"))
		return H13List;
	if(!strcmp(s, "cat"))
		return H13Cat;
	if(!strcmp(s, "hex"))
		return H13Hex;
	return 0;
}
