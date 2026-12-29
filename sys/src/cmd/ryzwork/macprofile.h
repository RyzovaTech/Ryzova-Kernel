/* SPDX-License-Identifier: GPL-3.0-only */
/* K21. M22-M31 are cumulative, in the order consumed by m22_parse.
 * Profile 0 keeps the original standalone demand loader. */
static char *maclevels[] = {
	"--posix", "--vfs", "--ipc", "--dispatch", "--foundation", "--graphics", "--text", "--animation", "--appkit", "--desktop", 0
};

static int
maclevel(char *name)
{
	int i;

	for(i=0; maclevels[i]; i++)
		if(!strcmp(name, maclevels[i]+2))
			return i+1;
	return 0;
}

/* Check the entry envelope with at most 64 KiB of load commands. The
 * interpreter still owns section, binding and framework validation. */
static int
macentry(unsigned char *cmd, unsigned left, unsigned count, Offset bytes, int arm)
{
	Offset entry, textend;
	unsigned width, start, dyld, segments, i;
	unsigned char *p;

	start = 32+left;
	entry = textend = dyld = segments = 0;
	p = cmd;
	for(i=0; i<count; i++){
		if(left < 8)
			return 0;
		width = dword(p+4);
		if(width < 8 || width%8 || width > left)
			return 0;
		switch(dword(p)){
		case 0x19: /* LC_SEGMENT_64 */
			if(++segments > 8 || width < 72 || (width-72)%80 ||
			   (width-72)/80 != dword(p+64) || quad(p+40) > bytes ||
			   quad(p+48) > bytes-quad(p+40) || quad(p+48) > quad(p+32) ||
			   dword(p+56) != dword(p+60) || (dword(p+60)&6) == 6)
				return 0;
			if(!memcmp(p+8, "__TEXT", 7)){
				if(textend || quad(p+40) || dword(p+60) != 5)
					return 0;
				textend = quad(p+48);
			}
			break;
		case 0xe: /* LC_LOAD_DYLINKER */
			if(dyld++ || width < 26 || dword(p+8) != 12 ||
			   memcmp(p+12, "/usr/lib/dyld", 14))
				return 0;
			break;
		case 0x80000028U: /* LC_MAIN */
			if(entry || width != 24 || quad(p+16))
				return 0;
			entry = quad(p+8);
			if(entry < start || (arm && entry%4))
				return 0;
			break;
		}
		p += width;
		left -= width;
	}
	return !left && dyld && entry && entry < textend;
}

static int
macexecutable(WorkImage *w)
{
	unsigned char h[32], *cmd;
	unsigned count, left;
	int ok;

	if(w->bytes >= ((Offset)1<<48) || !fetch(w, 0, h, sizeof h))
		return 0;
	count = dword(h+16);
	left = dword(h+20);
	if((!strcmp(w->cpu,"amd64") ? (dword(h+8)&0xffffff) != 3 : dword(h+8) != 0) ||
	   (dword(h+24)&0x85) != 0x85 || dword(h+28) ||
	   !count || count > 512 || left < 8*count || left > 65536 || left > w->bytes-32)
		return 0;
	cmd = malloc(left);
	if(!cmd)
		return 0;
	ok = fetch(w, 32, cmd, left) && macentry(cmd, left, count, w->bytes, !strcmp(w->cpu, "arm64"));
	free(cmd);
	return ok;
}

/* M22 reserves the first 4096 bytes for vector metadata. Count each
 * terminating NUL and include only the basename as guest argv[0]. */
static int
macarguments(CorePlan *p)
{
	int i;
	unsigned long n;
	unsigned left;

	if(p->argc >= 32)
		return 0;
	p->program = strrchr(p->path, '/');
	p->program = p->program ? p->program+1 : p->path;
	left = 16384-4096;
	for(i=-1; i<p->argc; i++){
		n = strlen(i < 0 ? p->program : p->argv[i]);
		if(n >= left)
			return 0;
		left -= n+1;
	}
	return *p->program != 0;
}
