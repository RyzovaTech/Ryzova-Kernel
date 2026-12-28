/* SPDX-License-Identifier: GPL-3.0-only */
/* K19. One guest basename and one read-only source. No output directory,
 * disk swap path or private mapping is created by a plan. */
static int
cowalias(char *s)
{
	char stem[64];
	int i;

	if(!corename(s, 0) || s[strlen(s)-1] == '.')
		return 0;
	for(i=0; s[i] && s[i]!='.'; i++)
		stem[i] = s[i]>='A' && s[i]<='Z' ? s[i]+'a'-'A' : s[i];
	stem[i] = 0;
	if(!strcmp(stem,"con") || !strcmp(stem,"prn") ||
	   !strcmp(stem,"aux") || !strcmp(stem,"nul"))
		return 0;
	return !(i==4 && (!memcmp(stem,"com",3) || !memcmp(stem,"lpt",3)) &&
	         stem[3]>='1' && stem[3]<='9');
}

static int
cowsource(char *s)
{
#ifdef RYZ_PLAN9
	Dir *d;
	int ok;

	d = dirstat(s);
	if(!d)
		return 0;
	ok = !(d->qid.type & (QTDIR|QTMOUNT)) && (Offset)d->length <= ((Offset)8<<30);
	free(d);
	return ok;
#else
	struct stat st;

	return !lstat(s, &st) && S_ISREG(st.st_mode) && (Offset)st.st_size <= ((Offset)8<<30);
#endif
}

/* Count UTF-16 units after the same CRT quoting as cw_launch_argv.
 * argv[0] is a single module basename. Its backslashes are literal. */
static int
cowargs(CorePlan *p)
{
	const unsigned char *s, *end;
	char *base, *q;
	int i, c, units, slashes;

	if(p->argc >= 128)
		return 0;
	base = p->path;
	for(q=base; *q; q++)
		if(*q=='/' || *q=='\\')
			base = q+1;
	if(!*base)
		return 0;
	units = 1; /* final NUL */
	for(i=-1; i<p->argc; i++){
		units += i<0 ? 2 : 3; /* quotes and optional separator */
		s = (const unsigned char*)(i<0 ? base : p->argv[i]);
		end = s+strlen((const char*)s);
		slashes = 0;
		while(s<end){
			c = compact_utf8_next(&s, end);
			if(c<0 || (i<0 && c=='"'))
				return 0;
			units += c>0xffff ? 2 : 1;
			if(c=='"')
				units += slashes+1;
			slashes = c=='\\' ? slashes+1 : 0;
			if(units>1024 || (i<0 && units>3+256))
				return 0;
		}
		if(i>=0)
			units += slashes;
		if(units>1024)
			return 0;
	}
	return 1;
}
