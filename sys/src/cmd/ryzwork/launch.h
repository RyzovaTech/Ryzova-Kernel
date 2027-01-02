/* SPDX-License-Identifier: GPL-3.0-only */
/* K1-K3. A plan is private to one ryzwork invocation. No command strings. */
enum { WinEnvLimit = 16, MacClients = 4 };

typedef struct CorePlan CorePlan;
struct CorePlan {
	WorkImage image;
	char path[WorkPath+2];
	char *width, *height;
	int shell, apps, documents;
	char peer[MacClients-1][WorkPath+2];
	char *display, *dir, *alias, *file, *libs, *pages, *key, *value;
	Dependencies *objects;
	int input, stream, macprofile, wincow, nenv, childinput;
	char *child, *childname;
	char *winname[WinEnvLimit], *winvalue[WinEnvLimit];
	char *program;
	int ndll, forwarders;
	char *dll[K9Libraries];
	char *memory, *scope, *swap;
	int memory_mib, page_mib, swap_mib;
	char arena_bytes[16];
	int argc;
	char **argv;
};

/* Keep every relative image path literal, including option-shaped names. */
static int
corepath(char *dst, char *src)
{
	if(!*src || strlen(src) >= WorkPath)
		return 0;
	strcpy(dst, *src == '/' ? "" : "./");
	strcat(dst, src);
	return 1;
}

#include "macprofile.h"

static int
resourcekind(char *path, int directory)
{
#ifdef RYZ_PLAN9
	Dir *d;
	int ok;

	d = dirstat(path);
	if(!d)
		return 0;
	ok = ((d->mode & DMDIR) != 0) == directory;
	free(d);
	return ok;
#else
	struct stat st;

	return stat(path, &st) == 0 && (directory ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode));
#endif
}

/* Match the narrow Windows environment and macOS basename contracts. */
static int
corename(char *s, int env)
{
	char *p;

	if(!*s || strlen(s) >= 64 || !strcmp(s, ".") || !strcmp(s, ".."))
		return 0;
	if(env && *s >= '0' && *s <= '9')
		return 0;
	for(p=s; *p; p++)
		if(!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
		     (*p >= '0' && *p <= '9') || *p == '_' || (!env && (*p == '.' || *p == '-'))))
			return 0;
	return 1;
}

#include "wincow.h"

/* Windows launch limits include the trailing UTF-16 NUL. */
static int
coretext(char *value, int capacity)
{
	const unsigned char *p, *end;
	int scalar, units;

	p = (const unsigned char*)value;
	end = p+strlen(value);
	units = 0;
	while(p < end){
		scalar = compact_utf8_next(&p, end);
		if(scalar < 0)
			return 0;
		units += scalar > 0xffff ? 2 : 1;
		if(units >= capacity)
			return 0;
	}
	return 1;
}

/* W28 and M33 fold only ASCII letters. Valid UTF-8 has one encoding per scalar,
 * so non-ASCII name bytes must match exactly. */
static int
coreequal(char *a, char *b)
{
	int x, y;

	do{
		x = *a++;
		y = *b++;
		if(x >= 'a' && x <= 'z')x -= 'a'-'A';
		if(y >= 'a' && y <= 'z')y -= 'a'-'A';
		if(x != y)
			return 0;
	}while(x);
	return 1;
}

#include "macshell.h"

static char*
winentry(CorePlan *p, char *name, char *value)
{
	int i;

	if(p->nenv == WinEnvLimit)
		return "too many Windows settings";
	if(!*name || strchr(name, '=') || !coretext(name, 64) || !coretext(value, 256))
		return "invalid Windows setting";
	for(i=0; i<p->nenv; i++)
		if(coreequal(name, p->winname[i]))
			return "duplicate Windows setting";
	p->winname[i] = name;
	p->winvalue[i] = value;
	p->nenv++;
	return 0;
}

static char*
coreparse(CorePlan *p, int argc, char **argv)
{
	char *s, *v, *err;
	int i, mib;

	for(i=0; i<argc; i++){
		s = argv[i];
		if(strcmp(s, "--") == 0){
			i++;
			break;
		}
		if(strncmp(s, "--", 2))
			break;
		if(!strcmp(s, "--gui") || !strcmp(s, "--tty") || !strcmp(s, "--capture")){
			if(p->display)
				return "choose one display mode";
			p->display = !strcmp(s, "--gui") ? "auto" : s+2;
		}else if(!strcmp(s, "--stdin") || !strcmp(s, "--stream")){
			if(p->input || p->stream)
				return "choose one input mode";
			p->stream = !strcmp(s, "--stream");
			p->input = !p->stream;
		}else if(!strcmp(s, "--read-dir")){
			if(p->dir || ++i >= argc)
				return "expected one --read-dir DIR";
			p->dir = argv[i];
		}else if(!strcmp(s, "--win-env")){
			if(i+2 >= argc)
				return "expected --win-env NAME VALUE";
			err = winentry(p, argv[i+1], argv[i+2]);
			if(err)
				return err;
			i += 2;
		}else if(!strcmp(s, "--win-child")){
			if(p->child || i+2 >= argc)
				return "expected one --win-child NAME.exe FILE";
			p->childname = argv[++i];
			p->child = argv[++i];
			v = p->childname;
			if(!cowalias(v) || strlen(v)<5 || !coreequal(v+strlen(v)-4, ".exe"))
				return "invalid Windows child basename";
		}else if(!strcmp(s, "--win-child-input")){
			if(p->file || i+2 >= argc)
				return "expected one --win-child-input NAME FILE";
			p->alias = argv[++i];
			p->file = argv[++i];
			p->childinput = 1;
			if(!cowalias(p->alias))
				return "invalid Windows child input basename";
		}else if(!strcmp(s, "--win-cow")){
			if(p->file || i+2 >= argc)
				return "expected one --win-cow NAME FILE";
			p->alias = argv[++i];
			p->file = argv[++i];
			p->wincow = 1;
			if(!cowalias(p->alias))
				return "invalid Windows private view basename";
		}else if(!strcmp(s, "--read-file")){
			if(p->file || i+2 >= argc)
				return "expected one --read-file NAME FILE";
			p->alias = argv[++i];
			p->file = argv[++i];
			if(!corename(p->alias, 0))
				return "invalid read-only guest basename";
		}else if(!strcmp(s, "--mac-workspace") || !strcmp(s, "--mac-shell")){
			if(p->macprofile || i+2 >= argc)
				return "expected one desktop mode and WIDTH HEIGHT without --mac-profile";
			p->shell = !strcmp(s, "--mac-shell");
			p->macprofile = maclevel("desktop");
			p->width = argv[++i];
			p->height = argv[++i];
		}else if(!strcmp(s, "--mac-profile")){
			if(p->macprofile || ++i >= argc || !(p->macprofile = maclevel(argv[i])))
				return "expected one --mac-profile posix|vfs|ipc|dispatch|foundation|graphics|text|animation|appkit|desktop";
		}else if(!strcmp(s, "--dll")){
			if(p->ndll == K9Libraries || ++i >= argc || !*argv[i] || strlen(argv[i]) >= WorkPath)
				return "expected up to four --dll PATH grants";
			p->dll[p->ndll++] = argv[i];
		}else if(!strcmp(s, "--libs")){
			if(p->libs || ++i >= argc)
				return "expected one --libs DIR";
			p->libs = argv[i];
		}else if(!strcmp(s, "--env")){
			if(p->key || i+2 >= argc)
				return "expected one --env NAME VALUE";
			p->key = argv[++i];
			p->value = argv[++i];
			if(!corename(p->key, 1) || !coretext(p->value, 256))
				return "invalid Windows environment entry";
		}else if(!strcmp(s, "--memory")){
			if(p->memory || ++i >= argc || !(p->memory_mib = ryzmem_mib(argv[i])))
				return "expected one --memory MIB (1-4112)";
			p->memory = argv[i];
		}else if(!strcmp(s, "--swap")){
			if(p->swap || ++i >= argc || !(p->swap_mib = ryzmem_mib(argv[i])))
				return "expected one --swap MIB (1-4112)";
			p->swap = argv[i];
		}else if(!strcmp(s, "--demand")){
			if(p->pages || ++i >= argc || !(p->page_mib = ryzmem_mib(argv[i])))
				return "expected one --demand MIB (1-4112)";
			p->image.demand = 1;
			p->pages = argv[i];
		}else if(!strcmp(s, "--paged")){
			if(p->pages || ++i >= argc)
				return "expected one --paged MIB";
			p->pages = argv[i];
			mib = 0;
			for(v=p->pages; *v; v++){
				if(*v < '0' || *v > '9' || (mib=mib*10+(*v-'0')) > 4112)
					return "expected frame budget 1-4112 MiB";
			}
			if(!mib)
				return "expected frame budget 1-4112 MiB";
			p->page_mib = mib;
		}else
			return "unknown launch option (use -- before the image)";
	}
	if(i == argc || !corepath(p->path, argv[i]))
		return "missing or oversized application path";
	if(p->swap && !p->image.demand)
		return "--swap requires --demand";
	p->argc = argc-i-1;
	p->argv = argv+i+1;
	return 0;
}

/* An explicit cap can only tighten an existing runtime ceiling. Preview
 * reads PE SizeOfImage, never the (possibly sparse) file extent. The native
 * interpreter makes the final decision using its own validated plan. */
static char*
corememory(CorePlan *p)
{
	WorkImage *w;
	Offset need, cap, pe;
	unsigned char data[4];
	int mib;

	if(!p->memory)
		return 0;
	w = &p->image;
	mib = p->memory_mib;
	cap = ryzmem_bytes(mib);
	if(p->pages){
		p->scope = w->demand ? "pages" : "frames";
		if(p->page_mib > mib)
			return w->demand ? "--demand exceeds --memory" : "--paged exceeds --memory";
	}else if(!strcmp(w->target, "linux")){
		p->scope = "arenas";
		if(mib < RyzMemLinuxMiB)
			return "Linux requires at least 16 MiB for the initial arena";
		if(mib > RyzMemLinuxMaxMiB)
			mib = RyzMemLinuxMaxMiB;
#ifdef RYZ_PLAN9
		snprint(p->arena_bytes, sizeof p->arena_bytes, "%d", mib*RyzMemMiB);
#else
		snprintf(p->arena_bytes, sizeof p->arena_bytes, "%d", mib*RyzMemMiB);
#endif
	}else if(!strcmp(w->target, "windows")){
		p->scope = "image-stack-heap";
		if(!fetch(w, 60, data, 4))
			return "missing PE offset";
		pe = dword(data);
		if(!fetch(w, pe+24+56, data, 4) || !dword(data))
			return "invalid PE image size";
		need = (Offset)dword(data) + RyzMemWinExtra;
		if(need > cap || need > RyzMemWinMax)
			return "Windows image and runtime exceed guest memory limit";
	}else{
		p->scope = "arena";
		if(cap < RyzMemMacArena)
			return "macOS requires at least 9 MiB for the guest arena";
	}
	return 0;
}

/* Check both headers without starting a process. W29 reopens the named
 * image and owns full PE admission and all pipe and handle checks. */
static int
winchildimage(char *path)
{
	WorkImage child;
	int ok;

	if(strlen(path) >= WorkPath || !winsource(path, (Offset)8<<30))
		return 0;
	memset(&child, 0, sizeof child);
	child.demand = 1;
	if(openimage(&child, path))
		return 0;
	ok = !inspect(&child) && !child.base && !child.bundle &&
		!strcmp(child.target, "windows") && !strcmp(child.cpu, "amd64");
	close(child.fd);
	return ok;
}

static char*
corecheck(CorePlan *p, char *requested)
{
	WorkImage *w;
	char *target, *err;
	unsigned char h[64], ph[4];
	unsigned i, n;

	w = &p->image;
	target = w->target;
	if(!strcmp(requested, "macintosh"))
		requested = "macos";
	if(strcmp(requested, "auto") && strcmp(requested, target)){
		if(!strcmp(requested, "windows"))return "expected Windows PE executable";
		if(!strcmp(requested, "linux"))return "expected Linux ELF executable";
		if(!strcmp(requested, "macos"))return "expected 64-bit little-endian Mach-O";
		return "unknown Compact target";
	}
	if(p->ndll && (!w->demand || strcmp(target, "windows")))
		return "--dll requires Windows --demand";
	if(p->wincow || p->nenv || p->child || p->childinput){
		if(strcmp(target, "windows") || strcmp(w->cpu, "amd64") ||
		   p->display || p->libs || p->dir || p->key || p->input || p->stream ||
		   p->pages || p->memory || p->macprofile || (p->file && !p->wincow && !p->childinput))
			return "Windows grants require a standalone AMD64 Windows CLI";
		if(p->childinput && (!p->child || coreequal(p->alias, p->childname) ||
		   strlen(p->file) >= WorkPath || !winsource(p->file, 65536)))
			return "expected a distinct child input of at most 65536 bytes with --win-child";
		if(p->child && (p->wincow || !winchildimage(p->child)))
			return "expected an AMD64 Windows child without --win-cow";
		if(p->wincow && (strlen(p->file) >= WorkPath || !winsource(p->file, (Offset)8<<30)))
			return "expected a regular source of at most 8 GiB";
		if(!cowargs(p))
			return "invalid Windows module or command line";
		w->mode = p->child ? "win-child" : p->wincow ? "win-cow" : "win-env";
		return 0;
	}
	if(p->macprofile){
		if(!w->demand || strcmp(target, "macos") || w->bundle || w->base)
			return "--mac-profile requires --demand and a thin Mach-O executable";
		if(p->libs || p->dir || p->key || p->input || p->stream)
			return "unsupported Mac profile grant";
		/* M31 gives the display peer exclusive use of the event stream. */
		if(p->display && (p->macprofile != maclevel("desktop") || p->file))
			return "paged display requires --mac-profile desktop without file grants";
		if(p->file && (strlen(p->file) >= WorkPath || !resourcekind(p->file, 0)))
			return "invalid read file grant";
		if(!macexecutable(w))
			return "invalid Mac profile executable header or entry";
		if(p->width)
			return macworkspace(p);
		if(!macarguments(p))
			return "Mac profile argv exceeds 32 entries or 12288 bytes";
		w->mode = "demand-mac";
		return corememory(p);
	}
	if(w->demand){
		if(p->display || p->libs || p->dir || p->file || p->key || p->input || p->stream ||
		   strcmp(w->cpu, "amd64"))
			return "--demand requires a standalone thin AMD64 image or a supported AMD64 Mach-O slice";
		if(w->bundle)
			w->mode = w->base ? "demand-bundle-universal" : "demand-bundle";
		else
			w->mode = w->base ? "demand-universal" : "demand";
		if(strcmp(target, "linux")){
			unsigned char header[PgSize];
			DemandImage image;

			if(p->argc)
				return "paged PE and Mach-O accept no arguments";
			if(p->ndll){
				K9Link *graph;

				graph = k9plan(w->fd, w->bytes, p->ndll, p->dll);
				if(!graph)
					return "unsupported private PE dependency graph";
				p->forwarders = graph->forwarders;
				if(graph->rebased)
					w->mode = graph->delayed ? "demand-delay-rebased" : "demand-rebased";
				else
					w->mode = graph->delayed ? "demand-delay" : "demand-linked";
				k9drop(graph);
				return corememory(p);
			}
			if(!fetch(w, 0, header, w->bytes < PgSize ? (unsigned)w->bytes : PgSize) ||
			   !dm_plan(&image, !strcmp(target, "macos"), header, w->bytes))
				return "unsupported freestanding demand image";
			return corememory(p);
		}
	}
	if(p->display && strcmp(w->cpu, "amd64"))
		return "display requires AMD64";
	if(p->stream && strcmp(target, "macos") && strcmp(target, "windows"))
		return "--stream requires Windows or macOS";
	if(p->input || p->stream){
		if(p->display || p->libs || p->dir || p->file || p->key)
			return "redirected input requires a standalone terminal application";
		if(!strcmp(target, "linux") && !p->pages){
			p->pages = p->memory && p->memory_mib < 16 ? p->memory : "16";
			p->page_mib = ryzmem_mib(p->pages);
		}
	}
	if(p->pages){
		if(strcmp(target, "linux") || p->display || p->libs || p->dir || p->file || p->key)
			return "paging requires a standalone static Linux image";
		if(!fetch(w, 0, h, sizeof h) || word(h+16) != 2)
			return "paging requires ET_EXEC";
		n = word(h+56);
		if(quad(h+32) > 4096-56*n)
			return "paging requires first-page program headers";
		for(i=0; i<n; i++)
			if(!fetch(w, quad(h+32)+56*i, ph, sizeof ph) ||
			   dword(ph) == 2 || dword(ph) == 3 || dword(ph) == 7)
				return "paging does not support dynamic loading or TLS";
	}
	err = corememory(p);
	if(err)
		return err;
	if(p->key && (strcmp(target, "windows") || p->display))
		return "--env requires Windows CLI";
	if(p->dir && !strcmp(target, "macos"))
		return "macOS requires --read-file";
	if(p->file && strcmp(target, "macos"))
		return "--read-file requires macOS";
	if(p->dir && (strlen(p->dir) >= WorkPath || !resourcekind(p->dir, 1)))
		return "invalid read directory grant";
	if(p->file && !resourcekind(p->file, 0))
		return "invalid read file grant";
	if(p->libs){
		if(strcmp(target, "linux") || p->display)
			return "--libs requires Linux CLI";
		if(!resourcekind(p->libs, 1))
			return "invalid library directory";
		return dependencies(w, p->libs, &p->objects);
	}
	return 0;
}

/* Build the exact vector used by exec before reporting a successful plan.
 * The fixed prefix holds at most 3 display words, 25 Windows options or
 * 8 Linux options + 2 per object, and 3 image words. Each W28 setting
 * needs three additional words, including its switch. */
static char*
corevector(CorePlan *p, char ***result)
{
	static char mountarg[WorkPath+16], libarg[MaxGrants][WorkPath+DepLen+8];
	char **v, *target, *name;
	int n, i, redirected;
	unsigned j;

	if(p->argc > 4096)
		return "too many application arguments";
	v = malloc((32+2*MaxGrants+3*p->nenv+p->argc)*sizeof(char*));
	if(!v)
		return "cannot allocate launch arguments";
	target = p->image.target;
	n = 0;
	if(p->display){
		v[n++] = "/amd64/bin/ryzgui";
		v[n++] = p->display;
	}
	if(p->wincow || p->nenv || p->child || p->childinput){
		v[n++] = "/amd64/bin/compact-windows";
		v[n++] = "-scale";
		v[n++] = "-cli";
		v[n++] = "-b";
		v[n++] = "16777216";
		for(i=0; i<p->nenv; i++){
			v[n++] = "-env";
			v[n++] = p->winname[i];
			v[n++] = p->winvalue[i];
		}
		if(p->child){
			v[n++] = "-child";
			v[n++] = p->childname;
			v[n++] = p->child;
			if(p->childinput){
				v[n++] = "-child-input";
				v[n++] = p->alias;
				v[n++] = p->file;
			}
		}else if(p->wincow){
			v[n++] = "-workdir";
			v[n++] = ".";
			v[n++] = "-cow-file";
			v[n++] = p->alias;
			v[n++] = p->file;
		}
		v[n++] = "-stdio";
		v[n++] = "-argv";
	}else if(p->image.demand){
		v[n++] = !strcmp(target, "linux") ? "/amd64/bin/compact-linux" :
		         !strcmp(target, "windows") ? "/amd64/bin/compact-windows" :
		         "/amd64/bin/compact-macos-m8";
		if(p->display)v[n++] = "-G";
		v[n++] = "--demand";
		v[n++] = p->pages;
		if(p->swap){
			v[n++] = "--swap";
			v[n++] = p->swap;
		}
		if(p->width){
			v[n++] = p->shell ? "--shell" : "--workspace";
			v[n++] = p->width;
			v[n++] = p->height;
		}else if(p->macprofile){
			for(i=0; i<p->macprofile; i++)
				v[n++] = maclevels[i];
			if(p->file){
				v[n++] = "--read-only";
				v[n++] = p->alias;
				v[n++] = p->file;
			}
			v[n++] = p->path;
			v[n++] = "--";
		}
		for(i=0; i<p->ndll; i++){
			v[n++] = "--dll";
			v[n++] = p->dll[i];
		}
	}else if(!strcmp(target, "linux")){
		v[n++] = "/amd64/bin/compact-linux";
		if(p->display)v[n++] = "-G";
		if(p->pages){
			v[n++] = p->input ? "--paged-stdin" : "--paged";
			v[n++] = p->pages;
		}else{
			v[n++] = "--drive";
			v[n++] = "-r";
			v[n++] = "-b";
			v[n++] = "16777216";
			if(p->memory){
				v[n++] = "-B";
				v[n++] = p->arena_bytes;
			}
			if(p->dir){
				strcpy(mountarg, "r:/home/share=");
				strcat(mountarg, p->dir);
				v[n++] = "-M";
				v[n++] = mountarg;
			}
			/* library() already checked that DIR/NAME fits 1024 bytes. */
			if(p->objects)
				for(j=0; j<p->objects->n; j++){
					name = p->objects->name[j];
					strcpy(libarg[j], "/lib/");
					strcat(libarg[j], name);
					strcat(libarg[j], "=");
					strcat(libarg[j], p->libs);
					strcat(libarg[j], "/");
					strcat(libarg[j], name);
					v[n++] = "-x";
					v[n++] = libarg[j];
				}
		}
	}else if(!strcmp(target, "windows")){
		redirected = p->input || p->stream;
		v[n++] = "/amd64/bin/compact-windows";
		if(p->display)v[n++] = "-G";
		if(p->memory){
			v[n++] = "--memory";
			v[n++] = p->memory;
		}
		v[n++] = "-stdio";
		if(p->input)v[n++] = "-stdin";
		if(p->stream){
			v[n++] = "-stream";
			v[n++] = "1048576";
		}
		if(!strcmp(p->image.mode, "sections"))v[n++] = "-sections";
		if(p->dir){
			v[n++] = "-r";
			v[n++] = p->dir;
			v[n++] = "-R";
			v[n++] = "9";
		}
		if(p->key){
			v[n++] = "-env";
			v[n++] = p->key;
			v[n++] = p->value;
		}
		v[n++] = "-P";
		v[n++] = "trace";
		if(p->key || p->display || redirected){
			v[n++] = "-b";
			v[n++] = "16777216";
		}
		v[n++] = "-a";
		v[n++] = redirected ? "0x9fff881b" : p->key ? "0x9fff887f" : "0x09880008";
		v[n++] = "-A";
		v[n++] = (p->key || redirected) ? "0xfffffffe" : "0x23f03c00";
		v[n++] = "-g";
		v[n++] = (p->key || redirected) ? "2:0xffffffff" : "2:0x1400041f";
		v[n++] = "-g";
		v[n++] = redirected ? "3:0x011fffff" : p->key ? "3:0x01ffffff" : "3:0x01e00000";
		v[n++] = "-argv";
	}else if(!strcmp(target, "macos")){
		v[n++] = "/amd64/bin/compact-macos-m8";
		if(p->display)v[n++] = "-G";
		if(p->memory){
			v[n++] = "--memory";
			v[n++] = p->memory;
		}
		v[n++] = p->stream ? "--stream" : p->input ? "--stdin" : "--run";
		if(p->file){
			v[n++] = "--read-only";
			v[n++] = p->alias;
			v[n++] = p->file;
		}
		v[n++] = p->path;
		v[n++] = "--";
	}else{
		free(v);
		return "unregistered Compact runtime";
	}
	v[n++] = p->program ? p->program : p->path;
	for(i=0; i<p->argc; i++)
		v[n++] = p->width ? p->peer[i] : p->argv[i];
	v[n] = 0;
	*result = v;
	return 0;
}

static char*
coreprepare(CorePlan *p, int argc, char **argv, char ***result)
{
	char *err;

	if(argc < 2)
		return "expected target and image";
	memset(p, 0, sizeof *p);
	err = coreparse(p, argc-1, argv+1);
	if(err)
		return err;
	/* M33 takes a catalog and a checkpoint path, not an image argv. */
	if(p->shell){
		err = macshell(p, argv[0]);
		if(err)
			return err;
		return corevector(p, result);
	}
	err = openimage(&p->image, p->path);
	if(err)
		return err;
	err = inspect(&p->image);
	if(!err)
		err = corecheck(p, argv[0]);
	close(p->image.fd);
	if(err)
		return err;
	return corevector(p, result);
}

static char*
corelaunch(int argc, char **argv, int preview)
{
	static CorePlan p;
	char *err, **v;

	err = coreprepare(&p, argc, argv, &v);
	if(err)
		return err;
	if(preview){
		/* Only fixed tokens, validated numbers and counts. No paths or argv. */
		if(p.shell){
			workprint("core=1 target=macos format=catalog cpu=%s mode=mac-shell display=%s read=catalog libs=0 env=0 paged_mib=%d apps=%d documents=%d size=%sx%s total_pages_mib=%d%s%s scope=shell-pages state=%s args=0 check=entry\n",
				p.image.cpu, p.display, p.page_mib, p.apps, p.documents, p.width, p.height,
				p.page_mib*p.apps, p.memory ? " memory_mib=" : "", p.memory ? p.memory : "",
				!strcmp(p.peer[0], "-") ? "volatile" : "persistent");
			free(v);
			return 0;
		}
		if(p.width){
			workprint("core=1 target=macos format=Mach-O64 cpu=%s mode=mac-workspace display=%s read=none libs=0 env=0 paged_mib=%d clients=%d size=%sx%s total_pages_mib=%d%s%s scope=workspace-pages mac_profile=desktop args=0 check=entry\n",
				p.image.cpu, p.display, p.page_mib, p.argc+1, p.width, p.height,
				p.page_mib*(p.argc+1), p.memory ? " memory_mib=" : "", p.memory ? p.memory : "");
			free(v);
			return 0;
		}
		workprint("core=1 target=%s format=%s cpu=%s mode=%s display=%s read=%s libs=%d env=%d paged_mib=%s%s%s%s%s%s%s%s%s%s%s args=%d check=%s\n",
			p.image.target, p.image.format, p.image.cpu, p.image.mode,
			p.display ? p.display : "off", p.dir ? "dir" : p.childinput ? "child" : p.file ? "file" : "none",
			p.objects ? (int)p.objects->n : p.ndll, p.nenv + (p.key != 0), p.pages ? p.pages : "0",
			p.stream ? " stream=1048576" : p.input ? " stdin=65536" : "",
			p.memory ? " memory_mib=" : "", p.memory ? p.memory : "",
			p.memory ? " scope=" : "", p.memory ? p.scope : "",
			p.swap ? " swap_mib=" : "", p.swap ? p.swap : "",
			p.forwarders ? " forwarders=on" : "",
			p.macprofile ? " mac_profile=" : "", p.macprofile ? maclevels[p.macprofile-1]+2 : "",
			p.argc, p.macprofile ? "entry" : p.ndll ? "imports" : "header");
		free(v);
		return 0;
	}
#ifdef RYZ_PLAN9
	exec(v[0], v);
	free(v);
	return "cannot execute selected Compact runtime";
#else
	free(v);
	return "launch requires the Ryzova guest";
#endif
}
