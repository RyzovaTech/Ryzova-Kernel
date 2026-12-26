/* SPDX-License-Identifier: GPL-3.0-only */
/* #d exposes numeric descriptors and matching ctl entries. Check for
 * any remaining descriptors in a second pass after pruning. */
static int
descriptors(int prune)
{
	Dir *d;
	char *end;
	int fd, seen, ok;
	long i, n, id;

	fd = open("#d", OREAD);
	if(fd < 0)
		return 0;
	if(fd == 0){
		close(fd);
		return 0;
	}
	seen = 0;
	ok = 1;
	while((n = dirread(fd, &d)) > 0){
		for(i = 0; i < n; i++){
			id = strtol(d[i].name, &end, 10);
			if(end == d[i].name || id < 0 || (*end && strcmp(end, "ctl"))){
				ok = 0;
				break;
			}
			if(*end)
				continue;
			if(id == 0)
				seen |= 1;
			else if(id == fd)
				seen |= 2;
			else if(!prune || close(id) < 0){
				ok = 0;
				break;
			}
		}
		free(d);
		if(!ok)
			break;
	}
	return close(fd) == 0 && ok && n == 0 && seen == 3;
}

int
h2isolate(void)
{
	int fd, p[2];
	long n;

	/* A fresh name group still inherits the working directory. */
	if(rfork(RFCNAMEG|RFCENVG|RFFDG|RFNOTEG|RFREND|RFNOMNT) < 0 ||
	   chdir("/") < 0 || !descriptors(1) || !descriptors(0))
		return 0;
	/* RFNOMNT alone retains several device trees. Remove them too. */
	fd = open("#c/drivers", OWRITE);
	if(fd < 0)
		return 0;
	n = write(fd, "chdev ~", 7);
	if(close(fd) < 0 || n != 7)
		return 0;
	if(access("#c/drivers", AEXIST) == 0 || access("#d", AEXIST) == 0 ||
	   access("#e", AEXIST) == 0 || access("#p", AEXIST) == 0 ||
	   access("#u/usb", AEXIST) == 0 || access("/dev/usb", AEXIST) == 0 ||
	   access("/bin/rc", AEXIST) == 0 ||
#ifdef H13_CHILD
	   access("./h13worker", AEXIST) == 0 ||
#endif
#ifdef H12_CHILD
	   access("./h12worker", AEXIST) == 0 ||
#endif
#ifdef H11_CHILD
	   access("./h11worker", AEXIST) == 0 ||
#endif
#ifdef H5_RUNTIME
#ifdef H7_RUNTIME
	   access("./h7worker", AEXIST) == 0 ||
#else
	   access("./h5worker", AEXIST) == 0 ||
#endif
#else
	   access("./h2lab", AEXIST) == 0 ||
#endif
	   pipe(p) >= 0)
		return 0;
	return 1;
}
