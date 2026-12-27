// SPDX-License-Identifier: GPL-3.0-only
#include <u.h>
#include <libc.h>
#include <mp.h>
#include <libsec.h>

enum { Maxfiles = 32, Maxmanifest = 4096, Maxbytes = 64*1024*1024 };

typedef struct Entry Entry;
struct Entry {
	char *name;
	char *digest;
};
static Entry files[Maxfiles];
static int nfiles;
static char manifest[Maxmanifest+1];
static char *stage;
static int vault;
static uchar signature[512];
static int siglen;
static char *vaultroot = "/adm/ryz/vault";

static char*
join(char *dir, char *name)
{
	char *p = smprint("%s/%s", dir, name);
	if(p == nil)
		sysfatal("out of memory");
	return p;
}

static int
ispin(char *s)
{
	return strlen(s) == 64 && strspn(s, "0123456789abcdef") == 64;
}

static void
checkhash(uchar *hash, char *pin)
{
	char hex[65];
	int i;

	for(i = 0; i < 32; i++)
		sprint(hex+2*i, "%02x", hash[i]);
	if(strcmp(hex, pin) != 0)
		sysfatal("digest mismatch");
}

static void
cleanup(void)
{
	int i;

	if(stage != nil){
		for(i = 0; i < nfiles; i++)
			remove(join(stage, files[i].name));
		remove(join(stage, "manifest"));
		if(vault) remove(join(stage, "manifest.sig"));
		remove(stage);
	}
}

static void
loadmanifest(char *dir, char *pin)
{
	uchar hash[32];
	char *p, *end, *space;
	int fd, n, i;

	fd = open(join(dir, "manifest"), OREAD);
	if(fd < 0)
		sysfatal("open manifest: %r");
	n = readn(fd, manifest, sizeof manifest);
	close(fd);
	if(n <= 0 || n > Maxmanifest || manifest[n-1] != '\n' || memchr(manifest, 0, n) != nil)
		sysfatal("invalid manifest length or encoding");
	sha2_256((uchar*)manifest, n, hash, nil);
	checkhash(hash, pin);
	manifest[n] = 0;
	nfiles = 0;
	for(p = manifest; *p; p = end+1){
		end = strchr(p, '\n');
		*end = 0;
		space = strchr(p, ' ');
		if(nfiles == Maxfiles || space == nil)
			sysfatal("invalid manifest entry");
		*space++ = 0;
		if(!ispin(p) || *space == 0 || strlen(space) > 63 ||
		   strspn(space, "abcdefghijklmnopqrstuvwxyz0123456789_-") != strlen(space) ||
		   strcmp(space, "manifest") == 0 || (nfiles == 0 && strcmp(space, vault ? "system" : "app") != 0))
			sysfatal("invalid digest or package filename");
		for(i = 0; i < nfiles; i++)
			if(strcmp(files[i].name, space) == 0)
				sysfatal("duplicate package filename");
		files[nfiles].name = space;
		files[nfiles++].digest = p;
	}
}

// Hash precisely the bytes written into the private staging directory.
static void
payloads(char *dir, char *out)
{
	uchar buf[8192], hash[32];
	DigestState st;
	int i, in, dest, n;
	long total = 0;

	for(i = 0; i < nfiles; i++){
		in = open(join(dir, files[i].name), OREAD);
		if(in < 0)
			sysfatal("open %s: %r", files[i].name);
		dest = -1;
		if(out != nil){
			dest = create(join(out, files[i].name), OWRITE|OEXCL, !vault && i == 0 ? 0700 : 0600);
			if(dest < 0)
				sysfatal("create %s: %r", files[i].name);
		}
		memset(&st, 0, sizeof st);
		while((n = read(in, buf, sizeof buf)) > 0){
			total += n;
			if(total > Maxbytes)
				sysfatal("package too large");
			sha2_256(buf, n, nil, &st);
			if(dest >= 0 && write(dest, buf, n) != n)
				sysfatal("write %s: %r", files[i].name);
		}
		if(n < 0)
			sysfatal("read %s: %r", files[i].name);
		close(in);
		if(dest >= 0 && close(dest) < 0)
			sysfatal("close payload: %r");
		sha2_256(nil, 0, hash, &st);
		checkhash(hash, files[i].digest);
	}
}

static int
readbounded(char *path, uchar *data, int cap)
{
	int fd, n;
	uchar extra;
	fd = open(path, OREAD);
	if(fd < 0)
		sysfatal("missing verification input: %r");
	n = readn(fd, data, cap);
	if(n <= 0 || read(fd, &extra, 1) != 0)
		sysfatal("invalid verification input");
	close(fd);
	return n;
}

static void
verify(char *dir, char *pin)
{
	uchar cert[4096], hash[32];
	RSApub *key;
	char *msg;
	int n, bits;

	n = readbounded("/adm/ryz/vault/signer.der", cert, sizeof cert);
	key = X509toRSApub(cert, n, nil, 0);
	if(key == nil)
		sysfatal("invalid vault signer");
	bits = mpsignif(key->n);
	if(bits < 2048 || bits > 4096)
		sysfatal("invalid vault key size");
	siglen = readbounded(join(dir, "manifest.sig"), signature, sizeof signature);
	msg = smprint("ryzova-system-snapshot-v1\n%s\n", pin);
	sha2_256((uchar*)msg, strlen(msg), hash, nil);
	if(siglen != (bits+7)/8 || X509rsaverifydigest(signature, siglen, hash, sizeof hash, key) != nil)
		sysfatal("vault signature rejected");
	rsapubfree(key);
	free(msg);
}

static void
vaultoperator(void)
{
	Dir *d;

	d = dirstat(vaultroot);
	if(d == nil || (d->mode & (DMDIR|0777)) != (DMDIR|0700) || strcmp(d->uid, getuser()) != 0)
		sysfatal("vault operator required");
	free(d);
}

/* Complete the paired recovery disk's writeback after hjfs has drained.
 * Only the guest's secondary virtio unit is qualified. No caller-supplied
 * device or command. The raw device returns a separate readnum status. */
static void
recoverysync(void)
{
	uchar cdb[10] = {0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0};
	char buf[4096];
	int fd, n, i;

	fd = open("/dev/sdctl", OREAD);
	if(fd < 0)
		sysfatal("storage controller: %r");
	n = read(fd, buf, sizeof(buf)-1);
	close(fd);
	if(n <= 0)
		sysfatal("missing storage controller");
	buf[n] = 0;
	if(strncmp(buf, "sd0 virtio ", 11) != 0 && strstr(buf, "\nsd0 virtio ") == nil)
		sysfatal("unsupported recovery controller");
	fd = open("/dev/sd01/raw", ORDWR);
	if(fd < 0)
		sysfatal("open recovery disk: %r");
	/* SYNCHRONIZE CACHE(10), IMMED clear. Consume the no-data phase
	 * before checking GOOD. A successful write alone is insufficient. */
	if(write(fd, cdb, sizeof cdb) != sizeof cdb || read(fd, buf, 1) < 0)
		sysfatal("recovery disk sync: %r");
	n = read(fd, buf, sizeof buf);
	close(fd);
	for(i = 0; i < n && buf[i] == ' '; i++)
		;
	if(i >= n || buf[i++] != '0')
		sysfatal("recovery disk sync failed");
	for(; i < n; i++)
		if(buf[i] != ' ')
			sysfatal("invalid recovery disk status");
}

void
main(int argc, char **argv)
{
	char *home, *root, *pin, *final, *tmp;
	int installing, fd, i, attempt;
	Dir rename;

	if(argc == 2 && strcmp(argv[1], "recovery-sync") == 0){
		vaultoperator();
		recoverysync();
		exits(nil);
	}
	vault = argc >= 2 && (strcmp(argv[1], "vault-accept") == 0 || strcmp(argv[1], "vault-check") == 0);
	installing = argc == 4 && strcmp(argv[1], vault ? "vault-accept" : "install") == 0;
	if(!installing && !(argc == 3 && strcmp(argv[1], vault ? "vault-check" : "path") == 0))
		sysfatal("usage: ryz pkg install DIRECTORY SHA256 | ryz pkg path SHA256");
	pin = argv[argc-1];
	if(!ispin(pin))
		sysfatal("expected a lowercase SHA-256 digest");
	home = getenv("home");
	if(home == nil || home[0] != '/')
		sysfatal("absolute home directory required");
	if(vault){
		vaultoperator();
		root = vaultroot;
	}else
		root = join(home, "ryz-packages");
	final = join(root, pin);
	if(installing){
		if(vault) verify(argv[2], pin);
		loadmanifest(argv[2], pin);
		if(access(root, AEXIST) < 0){
			fd = create(root, OREAD, DMDIR|0700);
			if(fd >= 0)
				close(fd);
			else if(access(root, AEXIST) < 0)
				sysfatal("create store: %r");
		}
		if(access(final, AEXIST) < 0){
			for(attempt = 0; ; attempt++){
				tmp = smprint("%s/.stage-%d-%d", root, getpid(), attempt);
				fd = create(tmp, OREAD, DMDIR|0700);
				if(fd >= 0)
					break;
				if(attempt >= 128 || access(tmp, AEXIST) < 0)
					sysfatal("create staging directory: %r");
				free(tmp);
			}
			close(fd);
			stage = tmp;
			atexit(cleanup);
			payloads(argv[2], stage);
			fd = create(join(stage, "manifest"), OWRITE|OEXCL, 0600);
			if(fd < 0)
				sysfatal("create manifest: %r");
			for(i = 0; i < nfiles; i++)
				if(fprint(fd, "%s %s\n", files[i].digest, files[i].name) != 66+strlen(files[i].name))
					sysfatal("write manifest: %r");
			if(close(fd) < 0)
				sysfatal("close manifest: %r");
			if(vault){
				fd = create(join(stage, "manifest.sig"), OWRITE|OEXCL, 0400);
				if(fd < 0 || write(fd, signature, siglen) != siglen || close(fd) < 0)
					sysfatal("stage vault signature: %r");
			}
			nulldir(&rename);
			rename.name = pin;
			if(dirwstat(stage, &rename) == 0)
				stage = nil;
			else if(access(final, AEXIST) < 0)
				sysfatal("publish package: %r");
			else{
				cleanup();
				stage = nil;
			}
		}else
			payloads(argv[2], nil);
	}
	if(vault) verify(final, pin);
	loadmanifest(final, pin);
	payloads(final, nil);
	print("%s\n", final);
	exits(nil);
}
