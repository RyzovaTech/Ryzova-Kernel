/* SPDX-License-Identifier: GPL-3.0-only */
#include <u.h>
#include <libc.h>
#include "editline.h"

static EditHistory hist;
static Editline line;
static EditPaste paste;
static EditMatch match;
static int ctl = -1;

static void
restore(void)
{
	if(ctl >= 0){
		fprint(2,"\033[?2004l");
		write(ctl,"rawoff",6);
		close(ctl);
		ctl = -1;
	}
}

static int
getkey(void)
{
	char b[UTFmax];
	int i;
	Rune r;

	for(i=0; i<UTFmax;){
		if(read(0,b+i,1) != 1)
			exits("input");
		if(fullrune(b,++i)){
			if(chartorune(&r,b) == 1 && r == Runeerror)
				exits("invalid utf");
			return r;
		}
	}
	exits("utf");
	return 0;
}

static int
key(void)
{
	int k, s[16], i;

	k = getkey();
	if(k != 27)
		return k;
	k = getkey();
	if(k != '[' && k != 'O')
		return 0;
	for(i=0;i<16;i++){
		k = s[i] = getkey();
		if(k >= 64 && k <= 126)
			return editsequence(s,i+1);
	}
	exits("sequence");
	return 0;
}

static void
candidate(int start, char *name, int directory)
{
	static int buf[1024];
	int n;
	Rune r;

	for(n=0; *name && n<1024; n++){
		name += chartorune(&r,name);
		buf[n] = r;
	}
	if(*name || (directory && n == 1024))
		return;
	if(directory)
		buf[n++] = '/';
	editcandidate(&match,&line,start,buf,n);
}

static void
complete(void)
{
	static char *cmd[] = {"ryz","exit","pwd","cd","ls",nil};
	static char *sub[] = {"start","stop","status","shell","build","env","workflow","target","service","network","run","test","debug","app","script","cmd",nil};
	static char dir[1024*UTFmax+1];
	int i, j, n, fd, start;
	char **list;
	Dir *d;
	Rune r;

	match.found = 0;
	for(i=0;i<line.cursor;i++)
		if(line.rune[i]=='\'' || line.rune[i]=='"' || line.rune[i]=='\\')
			return;
	while(i && line.rune[i-1]!=' ') i--;
	start = line.cursor;
	while(start>i && line.rune[start-1]!='/') start--;
	if(start == i && (i == 0 || (i == 4 && line.rune[0]=='r' && line.rune[1]=='y' && line.rune[2]=='z'))){
		for(list=i ? sub : cmd; *list; list++)
			candidate(start,*list,0);
	}else{
		for(j=0;i<start;i++){
			r = line.rune[i];
			j += runetochar(dir+j,&r);
		}
		dir[j]=0;
		fd=open(j ? dir : ".",OREAD);
		if(fd<0) return;
		while((n=dirread(fd,&d))>0){
			for(i=0;i<n;i++)
				candidate(start,d[i].name,(d[i].mode & DMDIR) != 0);
			free(d);
		}
		close(fd);
		if(n<0) return;
	}
	editcomplete(&match,&line);
}

static void
emit(int fd, Editline *l)
{
	int i;
	for(i=0;i<l->length;i++)
		fprint(fd,"%C",l->rune[i]);
}

static int
console(int fd)
{
	char path[128];
	return fd2path(fd,path,sizeof path)>=0 && strcmp(path,"/dev/cons")==0;
}

void
main(int argc, char **argv)
{
	int i,k,a;
	Rune r;
	char *s;

	if(!console(0) || !console(2))
		sysfatal("console required");
	for(i=1;i<argc;i++){
		for(s=argv[i];*s;){
			s += chartorune(&r,s);
			editinsert(&line,r);
		}
		editremember(&hist,&line);
		line.cursor=line.length=0;
	}
	ctl=open("/dev/consctl",OWRITE);
	if(ctl<0 || write(ctl,"rawon",5)!=5)
		sysfatal("raw console: %r");
	atexit(restore);
	fprint(2,"\033[?2004h");
	for(;;){
		fprint(2,"\r\033[2Kryz> ");
		emit(2,&line);
		if(line.cursor<line.length)
			fprint(2,"\033[%dD",line.length-line.cursor);
		do{
			k=key();
			a=editpaste(&paste,k);
			if(a==PastePreview && line.length){
				paste.state=PasteIdle;
				a=PasteReject;
			}
			if(a==PastePreview){
				fprint(2,"\r\n");
				emit(2,&paste.text);
				fprint(2,"\r\nRun pasted commands? [y/N] ");
			}
		}while(a==PasteHeld || a==PastePreview);
		if(a==PasteApproved){
			if(line.length==0){
				line=paste.text;
				break;
			}
			fprint(2,"\r\nClear draft before paste\r\n");
		}else if(a==PasteReject)
			fprint(2,"\r\nCancelled\r\n");
		else if(k==4 && line.length==0)
			exits(nil);
		else if(k=='\r' || k=='\n')
			break;
		else if(k==12)
			fprint(2,"\033[2J\033[H");
		else if(k=='\t')
			complete();
		else
			editkey(&hist,&line,k);
	}
	restore();
	fprint(2,"\r\n");
	emit(1,&line);
	print("\nRYZ_LINE\n");
	exits(nil);
}
