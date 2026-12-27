/* SPDX-License-Identifier: GPL-3.0-only */
/* The broker checks just four fixed MBR slots. No boot code, CHS
 * translation or linked partition tables. All LBAs are logical. */
#ifdef H11_NATIVE
#include <u.h>
#include <libc.h>
#define partrow(i,t,b,n,f) print("H14_PART %d type=%02ux start=%ud blocks=%ud format=%s\n", i,t,b,n,f)
#else
#include <stdio.h>
#include <string.h>
#define print printf
#define partrow(i,t,b,n,f) printf("H14_PART %d type=%02x start=%u blocks=%u format=%s\n", i,t,b,n,f)
#endif
#include "h13.h"

int
h14table(H13Byte *mbr, unsigned blocks, H14Slice *table)
{
	H13Byte *e, empty[16];
	H14Slice *p, *q;
	int i, j, count, active;

	if(mbr[510] != 0x55 || mbr[511] != 0xaa)
		return 0;
	memset(empty, 0, sizeof empty);
	memset(table, 0, H14Slots*sizeof *table);
	count = active = 0;
	for(i = 0; i < H14Slots; i++){
		e = mbr+446+16*i;
		if(!memcmp(e, empty, sizeof empty))
			continue;
		if(e[0] && (e[0] != 0x80 || active++))
			return 0;
		p = table+i;
		p->type = e[4];
		switch(p->type){
		case 0: case 0x05: case 0x0f: case 0x85: case 0xee:
			return 0;
		case 0x04: case 0x06: case 0x0e:
			p->bits = 16;
			break;
		case 0x0b: case 0x0c:
			p->bits = 32;
			break;
		}
		p->base = h13get(e+8);
		p->blocks = h13get(e+12);
		if(!p->base || !p->blocks || p->base >= blocks || p->blocks > blocks-p->base)
			return 0;
		/* Include unsupported entries in overlap checks. Both exclusive
		 * ends are representable after the subtraction check above. */
		for(j = 0; j < i; j++){
			q = table+j;
			if(q->blocks && p->base < q->base+q->blocks && q->base < p->base+p->blocks)
				return 0;
		}
		count++;
	}
	return count != 0;
}

void
h14show(H14Slice *table, int generation)
{
	H14Slice *p;
	int i;

	for(i = 0; i < H14Slots; i++){
		p = table+i;
		if(p->blocks)
			partrow(i+1, p->type, p->base, p->blocks,
				p->bits == 16 ? "FAT16" : p->bits == 32 ? "FAT32" : "unsupported");
	}
	print("H14_END generation=%d\n", generation);
}
