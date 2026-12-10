#include <assert.h>
#include "../sys/src/cmd/ryzline/editline.h"
int main(void){
	Editline l = {0};
	assert(editinsert(&l,'a') && editinsert(&l,' ') && editinsert(&l,0xd9a));
	editmove(&l,-1,1);
	assert(l.cursor == 2);
	editdelete(&l,0);
	editdelete(&l,1);
	assert(l.length == 1 && l.cursor == 1 && l.rune[0] == 'a');
	assert(!editinsert(&l,'\n') && !editinsert(&l,0xd800));
	while(l.length < 1024) assert(editinsert(&l,0x1f680));
	assert(!editinsert(&l,'x'));
	static EditHistory history;
	editkey(&history, &l, 3);
	editkey(&history, &l, 'a');
	editkey(&history, &l, 'x');
	editkey(&history, &l, 127);
	editkey(&history, &l, 'c');
	editkey(&history, &l, EditLeft);
	editkey(&history, &l, 'b');
	assert(l.length == 3 && l.rune[1] == 'b' && l.rune[2] == 'c');
	editkey(&history, &l, EditDelete);
	editkey(&history, &l, 8);
	assert(l.length == 1 && l.rune[0] == 'a');
	for(int i = 0; i < 40; i++){
		l.rune[0] = 'A' + i;
		editremember(&history, &l);
	}
	editkey(&history, &l, 3);
	editkey(&history, &l, '!');
	editkey(&history, &l, EditHome);
	for(int i = 0; i < 45; i++)
		editkey(&history, &l, EditUp);
	assert(l.rune[0] == 'A' + 8);
	for(int i = 0; i < 32; i++)
		editkey(&history, &l, EditDown);
	assert(l.rune[0] == '!' && l.cursor == 0);
	editkey(&history, &l, EditEnd);
	assert(l.cursor == 1);
	editkey(&history, &l, 18);
	assert(history.depth == 0 && l.rune[0] == '!');
	for(int i = 0; i < 2; i++){
		editkey(&history, &l, 3);
		editkey(&history, &l, 'a' + i);
		editkey(&history, &l, 0x0d9a);
		editremember(&history, &l);
	}
	editkey(&history, &l, 3);
	editkey(&history, &l, 0x0d9a);
	editkey(&history, &l, 18);
	assert(l.rune[0] == 'b' && l.cursor == 2);
	editkey(&history, &l, 18);
	assert(l.rune[0] == 'a');
	editkey(&history, &l, 18);
	assert(history.depth == 2 && l.rune[0] == 'a');
	editkey(&history, &l, EditDown);
	editkey(&history, &l, EditDown);
	assert(l.length == 1 && l.rune[0] == 0x0d9a);
	int left[] = {'1',';','5','D'};
	int paste[] = {'2','0','0','~'};
	int del[] = {'3','~'};
	assert(editsequence(del,2) == EditDelete);
	assert(editsequence(left,4) == EditWordLeft);
	left[3] = 'C';
	assert(editsequence(left,4) == EditWordRight);
	for(int n=0; n<4; n++) assert(!editsequence(paste,n));
	assert(editsequence(paste,4) == EditPasteStart);
	paste[2] = '1';
	assert(editsequence(paste,4) == EditPasteEnd);
	paste[2] = '2';
	assert(!editsequence(paste,4));
	int arrows[] = {'A','B','C','D','H','F'};
	int keys[] = {EditUp,EditDown,EditRight,EditLeft,EditHome,EditEnd};
	for(int i=0; i<6; i++) assert(editsequence(arrows+i,1) == keys[i]);
	EditPaste p = {0};
	int batch[] = {EditPasteStart,'a','\r','\n',0xd9a};
	for(int pass=0; pass<3; pass++){
		for(int i=0; i<5; i++) assert(editpaste(&p,batch[i]) == PasteHeld);
		assert(editpaste(&p,EditPasteEnd) == PastePreview);
		assert(p.text.length == 3 && p.text.rune[1] == '\n');
		if(pass == 2) assert(editpaste(&p,'y') == PasteApproved);
		else assert(editpaste(&p,pass ? 3 : '\n') == PasteReject && !p.text.length);
	}
	assert(editpaste(&p,EditPasteEnd) == PasteReject);
	assert(editpaste(&p,EditPasteStart) == PasteHeld);
	for(int i=0;i<1025;i++) assert(editpaste(&p,'x') == PasteHeld);
	assert(editpaste(&p,EditPasteEnd) == PasteReject);
	int bad[] = {EditPasteStart,3,EditPasteStart,EditPasteEnd,'y','\n'};
	for(int i=0;i<6;i++) assert(editpaste(&p,bad[i]) == PasteHeld);
	assert(editpaste(&p,EditPasteEnd) == PasteReject);
	assert(editpaste(&p,'a') == PastePass);
	for(int i=0; i<5; i++) assert(editpaste(&p,batch[i]) == PasteHeld);
	assert(editpaste(&p,EditPasteEnd) == PastePreview);
	assert(editpaste(&p,EditPasteStart) == PasteHeld);
	assert(editpaste(&p,'y') == PasteHeld);
	assert(editpaste(&p,EditPasteEnd) == PasteReject);
	EditMatch m = {0};
	Editline cmd = {{'r','y','z',' ','s',' ','x'},7,5};
	int service[] = {'s','e','r','v','i','c','e'};
	int server[] = {'s','e','r','v','e','r'};
	editcandidate(&m,&cmd,4,service,7);
	editcandidate(&m,&cmd,4,server,6);
	assert(editcomplete(&m,&cmd));
	assert(cmd.cursor == 8 && cmd.length == 10 && cmd.rune[7]=='v' && cmd.rune[9]=='x');
	Editline path = {{'/','t'},2,2};
	int tmp[] = {'t','m','p','/'};
	m.found = 0;
	editcandidate(&m,&path,1,tmp,4);
	assert(editcomplete(&m,&path) && path.rune[4]=='/');
	int unsafe[] = {';','x'};
	m.found = 0;
	editcandidate(&m,&path,5,unsafe,2);
	assert(!editcomplete(&m,&path));
	m.found = 0;
	editcandidate(&m,&path,5,tmp,4);
	path.length = 1023;
	assert(!editcomplete(&m,&path) && path.length == 1023);
	return 0;
}
