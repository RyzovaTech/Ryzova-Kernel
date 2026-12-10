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
	return 0;
}
