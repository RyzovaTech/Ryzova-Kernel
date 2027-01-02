/* SPDX-License-Identifier: GPL-3.0-only */
/* K24. Admit only M33 app registrations and named, read-only snapshots.
 * Never create the checkpoint, enumerate folders or run a client in plan.
 * The broker reopens trusted inputs and validates the records at launch. */
enum { ShellCatalog = 32768, ShellFiles = 32, ShellRecord = 192 };

typedef struct ShellNames ShellNames;
struct ShellNames {
	char *key[MacClients], *title[MacClients], *file[ShellFiles];
	int existing;
#ifdef RYZ_PLAN9
	int type;
	unsigned dev;
	uvlong path;
#else
	struct stat state;
#endif
};

/* Cache the identity once. Only the dedicated checkpoint may be absent.
 * M33 verifies both records and handles recovery at launch. */
static int
shellstate(ShellNames *names, char *path)
{
#ifdef RYZ_PLAN9
	Dir *d;
	int ok;

	d = dirstat(path);
	if(!d)
		return 1;
	names->existing = 1;
	names->type = d->type;
	names->dev = d->dev;
	names->path = d->qid.path;
	ok = !(d->qid.type & (QTDIR|QTMOUNT)) &&
		(!d->length || (d->length >= ShellRecord && d->length <= 2*ShellRecord));
	free(d);
	return ok;
#else
	struct stat *st;

	st = &names->state;
	if(lstat(path, st))
		return errno == ENOENT;
	names->existing = 1;
	return S_ISREG(st->st_mode) && st->st_nlink == 1 &&
	       (!st->st_size || (st->st_size >= ShellRecord && st->st_size <= 2*ShellRecord));
#endif
}

/* A catalog or a snapshot must be a bounded regular file. An image may
 * also be a bundle directory. No input may double as the checkpoint. */
static int
shellsource(ShellNames *names, char *path, int image, int limit)
{
#ifdef RYZ_PLAN9
	Dir *d;
	int ok;

	d = dirstat(path);
	if(!d)
		return 0;
	ok = !(d->qid.type & QTMOUNT) && (image ||
		(!(d->mode & DMDIR) && d->length >= 0 && d->length <= limit));
	if(names->existing && names->type == d->type && names->dev == d->dev &&
	   names->path == d->qid.path)
		ok = 0;
	free(d);
	return ok;
#else
	struct stat st;

	if(lstat(path, &st))
		return 0;
	if(names->existing && names->state.st_dev == st.st_dev && names->state.st_ino == st.st_ino)
		return 0;
	if(image)
		return S_ISREG(st.st_mode) || S_ISDIR(st.st_mode);
	return S_ISREG(st.st_mode) && st.st_size >= 0 && st.st_size <= limit;
#endif
}

static int
shellleaf(char *s, unsigned cap)
{
	return *s != '.' && strlen(s) < cap && !strpbrk(s, "/:\\");
}

/* The M33 handler lists use commas. Only identifiers admit dots. */
static int
shelltokens(char *s, int list)
{
	int first, c;

	if(strlen(s) >= (list ? 96 : 64))
		return 0;
	first = 1;
	for(; *s; s++){
		c = *s;
		if(list && !first && c == ','){
			first = 1;
			continue;
		}
		if(!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') &&
		   !(c >= '0' && c <= '9') && c != '-' && c != '+' && (list || c != '.'))
			return 0;
		first = 0;
	}
	return !first;
}

static char*
shellrow(CorePlan *p, ShellNames *names, int n, char **v)
{
	WorkImage app;
	int i, ok;

	if(n == 3 && !strcmp(v[0], "file")){
		if(p->documents == ShellFiles || !shellleaf(v[1], 128) ||
		   strlen(v[2]) >= WorkPath || !shellsource(names, v[2], 0, 4095))
			return "invalid shell document grant";
		for(i=0; i<p->documents; i++)
			if(coreequal(names->file[i], v[1]))
				return "duplicate shell document";
		names->file[p->documents++] = v[1];
		return 0;
	}
	if(n != 6 || strcmp(v[0], "app"))
		return "expected only app and file rows in shell catalog";
	if(p->apps == MacClients || !shelltokens(v[1], 0) || !shellleaf(v[2], 32) ||
	   !shelltokens(v[3], 1) || !shelltokens(v[4], 1) || *v[5] == '-' || strlen(v[5]) >= 512)
		return "invalid shell app registration";
	for(i=0; i<p->apps; i++)
		if(coreequal(names->key[i], v[1]) || coreequal(names->title[i], v[2]) ||
		   coreequal(names->key[i], v[2]) || coreequal(names->title[i], v[1]))
			return "ambiguous shell app registration";
	memset(&app, 0, sizeof app);
	app.demand = 1;
	if(!shellsource(names, v[5], 1, 0) || openimage(&app, v[5]))
		return "cannot open shell application";
	ok = !inspect(&app) && !app.base && !strcmp(app.target, "macos") && macexecutable(&app);
	close(app.fd);
	if(!ok)
		return "expected a thin shell Mach-O executable with a valid entry";
	if(!p->apps)
		p->image.cpu = app.cpu;
	else if(strcmp(app.cpu, p->image.cpu))
		p->image.cpu = "mixed";
	names->key[p->apps] = v[1];
	names->title[p->apps++] = v[2];
	return 0;
}

/* Keep name pointers inside the one bounded buffer until all rows pass. */
static char*
shellparse(CorePlan *p, ShellNames *names, char *data)
{
	char *row, *end, *v[6], *s, *err;
	int n;

	for(row=data; *row; row=end+1){
		end = strchr(row, '\n');
		*end = 0;
		if(end > row && end[-1] == '\r')
			end[-1] = 0;
		if(!*row)
			continue;
		v[0] = row;
		n = 1;
		for(s=row; *s; s++){
			if(*s == '\t'){
				if(n == 6 || s == v[n-1])
					return "invalid shell catalog fields";
				*s = 0;
				v[n++] = s+1;
			}else if((unsigned char)*s < 32 || *s == 127)
				return "invalid shell catalog text";
		}
		if(!*v[n-1])
			return "empty shell catalog field";
		err = shellrow(p, names, n, v);
		if(err)
			return err;
	}
	if(!p->apps)
		return "shell catalog needs one to four applications";
	if(p->memory && p->page_mib*p->apps > p->memory_mib)
		return "combined shell page budgets exceed --memory";
	return 0;
}

static char*
macshell(CorePlan *p, char *target)
{
	ShellNames names;
	char *data, *err;
	int fd, used;
	long n;

	if(strcmp(target, "auto") && strcmp(target, "macos") && strcmp(target, "macintosh"))
		return "Mac shell requires a macOS target";
	if(!p->display || !p->image.demand || p->page_mib > 64 || p->swap)
		return "Mac shell requires a display and --demand 1-64 without swap";
	if(p->libs || p->dir || p->file || p->key || p->input || p->stream ||
	   p->ndll || p->nenv || p->child)
		return "Mac shell grants come only from the catalog";
	if(ryzmem_mib(p->width) < 480 || ryzmem_mib(p->width) > WsWidth ||
	   ryzmem_mib(p->height) < 320 || ryzmem_mib(p->height) > WsHeight)
		return "invalid Mac shell size (480-1024 by 320-800)";
	if(p->argc != 1)
		return "expected shell catalog and state file or -";
	/* The second positional word uses the same literal path slot as M32. */
	memset(&names, 0, sizeof names);
	if(!strcmp(p->argv[0], "-"))
		strcpy(p->peer[0], "-");
	else if(!corepath(p->peer[0], p->argv[0]) || !shellstate(&names, p->peer[0]))
		return "expected a dedicated shell state file or -";
	if(!shellsource(&names, p->path, 0, ShellCatalog))
		return "expected a separate shell catalog of at most 32 KiB";
#ifdef RYZ_PLAN9
	fd = open(p->path, OREAD);
#else
	fd = open(p->path, O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
#endif
	if(fd < 0)
		return "cannot read shell catalog";
	data = malloc(ShellCatalog+2);
	if(!data){
		close(fd);
		return "cannot allocate shell catalog";
	}
	used = 0;
	while(used <= ShellCatalog){
		n = read(fd, data+used, ShellCatalog+1-used);
		if(n <= 0)
			break;
		used += n;
	}
	close(fd);
	if(n < 0 || used > ShellCatalog || memchr(data, 0, used))
		err = "invalid shell catalog";
	else{
		data[used] = '\n';
		data[used+1] = 0;
		err = shellparse(p, &names, data);
	}
	free(data);
	p->image.target = "macos";
	p->image.mode = "mac-shell";
	return err;
}
