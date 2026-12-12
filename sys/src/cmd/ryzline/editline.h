/* SPDX-License-Identifier: GPL-3.0-only */
typedef struct Editline Editline;
struct Editline {
	int rune[1024];
	int length;
	int cursor;
};

/* The caller supplies decoded Unicode scalar values. */
static int
editinsert(Editline *line, int rune)
{
	int i;

	if(line->length == 1024 || rune < 32 || (rune >= 127 && rune <= 159)
	|| (rune >= 0xd800 && rune <= 0xdfff) || rune > 0x10ffff)
		return 0;
	for(i = line->length; i > line->cursor; i--)
		line->rune[i] = line->rune[i-1];
	line->rune[line->cursor++] = rune;
	line->length++;
	return 1;
}

static void
editdelete(Editline *line, int backward)
{
	int i;

	if(backward){
		if(line->cursor == 0)
			return;
		line->cursor--;
	}
	if(line->cursor == line->length)
		return;
	for(i = line->cursor; i+1 < line->length; i++)
		line->rune[i] = line->rune[i+1];
	line->length--;
}

static void
editmove(Editline *line, int direction, int word)
{
	int p;

	p = line->cursor;
	if(direction < 0 && word){
		while(p > 0 && line->rune[p-1] == ' ') p--;
		while(p > 0 && line->rune[p-1] != ' ') p--;
	}else if(direction > 0 && word){
		while(p < line->length && line->rune[p] != ' ') p++;
		while(p < line->length && line->rune[p] == ' ') p++;
	}else if(direction < 0 && p > 0)
		p--;
	else if(direction > 0 && p < line->length)
		p++;
	line->cursor = p;
}

enum {
	EditLeft = 0x110000, EditRight, EditHome, EditEnd, EditDelete,
	EditWordLeft, EditWordRight, EditUp, EditDown, EditHistorySize = 32
};

typedef struct EditHistory EditHistory;
struct EditHistory {
	Editline entries[EditHistorySize];
	Editline draft;
	int next;
	int count;
	int depth;
};

static void
editremember(EditHistory *history, Editline *line)
{
	history->depth = 0;
	if(line->length == 0)
		return;
	history->entries[history->next] = *line;
	history->next = (history->next + 1) % EditHistorySize;
	if(history->count < EditHistorySize)
		history->count++;
}

/* Ctrl-R searches for the draft, repeated presses visit older matches. */
static void
editreverse(EditHistory *h, Editline *line)
{
	int depth, i, j;
	Editline *entry;

	if(h->depth == 0)
		h->draft = *line;
	for(depth = h->depth + 1; depth <= h->count; depth++){
		entry = &h->entries[(h->next + EditHistorySize - depth) % EditHistorySize];
		for(i = 0; i + h->draft.length <= entry->length; i++){
			for(j = 0; j < h->draft.length; j++)
				if(entry->rune[i+j] != h->draft.rune[j])
					break;
			if(j == h->draft.length){
				h->depth = depth;
				*line = *entry;
				line->cursor = line->length;
				return;
			}
		}
	}
}

static void
editkey(EditHistory *history, Editline *line, int key)
{
	int index;

	switch(key){
	case 18:
		editreverse(history, line);
		break;
	case 8:
	case 127:
		editdelete(line, 1);
		break;
	case EditDelete:
		editdelete(line, 0);
		break;
	case EditLeft:
	case EditWordLeft:
		editmove(line, -1, key == EditWordLeft);
		break;
	case EditRight:
	case EditWordRight:
		editmove(line, 1, key == EditWordRight);
		break;
	case EditHome:
	case 1:
		line->cursor = 0;
		break;
	case EditEnd:
	case 5:
		line->cursor = line->length;
		break;
	case 3:
		line->length = line->cursor = history->depth = 0;
		break;
	case EditUp:
	case EditDown:
		if(key == EditUp){
			if(history->depth == history->count)
				return;
			if(history->depth == 0)
				history->draft = *line;
			history->depth++;
		}else{
			if(history->depth == 0)
				return;
			if(--history->depth == 0){
				*line = history->draft;
				return;
			}
		}
		index = (history->next + EditHistorySize - history->depth) % EditHistorySize;
		*line = history->entries[index];
		line->cursor = line->length;
		break;
	default:
		editinsert(line, key);
	}
}

/* Decoded runes following ESC [ or ESC O. Never insert unknown keys. */
enum { EditPasteStart = 0x110100, EditPasteEnd, EditClear };
static int
editsequence(int *s, int n)
{
	if(n == 1){
		switch(s[0]){
		case 'A': return EditUp;
		case 'B': return EditDown;
		case 'C': return EditRight;
		case 'D': return EditLeft;
		case 'H': return EditHome;
		case 'F': return EditEnd;
		}
	}
	if(n == 2 && s[1] == '~'){
		switch(s[0]){
		case '1': case '7': return EditHome;
		case '4': case '8': return EditEnd;
		case '3': return EditDelete;
		}
	}
	if(n == 4 && s[0] == '1' && s[1] == ';' && s[2] == '5'){
		if(s[3] == 'D') return EditWordLeft;
		if(s[3] == 'C') return EditWordRight;
	}
	if(n == 4 && s[0] == '2' && s[1] == '0' && s[3] == '~'){
		if(s[2] == '0') return EditPasteStart;
		if(s[2] == '1') return EditPasteEnd;
	}
	return 0;
}

enum { PasteIdle, PasteCollect, PasteDrain, PasteReview };
enum { PastePass, PasteHeld, PasteReject, PastePreview, PasteApproved };
typedef struct EditPaste EditPaste;
struct EditPaste {
	Editline text;
	int state, cr, depth;
};

/* Consume decoded events before editkey. Preview the complete buffer.
 * Only PasteApproved releases text to the caller. Reset on disconnect.
 * The frontend must reject ESC in clipboard data before framing it. */
static int
editpaste(EditPaste *p, int key)
{
	if(p->state == PasteIdle){
		if(key != EditPasteStart)
			return key == EditPasteEnd ? PasteReject : PastePass;
		p->text.length = p->text.cursor = p->cr = 0;
		p->depth = 1;
		p->state = PasteCollect;
		return PasteHeld;
	}
	if(p->state == PasteReview && key == EditPasteStart)
		p->state = PasteDrain;
	if(p->state == PasteReview){
		p->state = PasteIdle;
		if(key == 'y')
			return PasteApproved;
		p->text.length = p->text.cursor = 0;
		return PasteReject;
	}
	if(key == EditPasteStart){
		p->state = PasteDrain;
		if(p->depth < 0x7fffffff)
			p->depth++;
	}
	if(key == EditPasteEnd){
		if(--p->depth > 0)
			return PasteHeld;
		if(p->state == PasteDrain || p->text.length == 0){
			p->state = PasteIdle;
			p->text.length = p->text.cursor = 0;
			return PasteReject;
		}
		p->state = PasteReview;
		return PastePreview;
	}
	if(p->state == PasteDrain)
		return PasteHeld;
	if(key == '\n' && p->cr){
		p->cr = 0;
		return PasteHeld;
	}
	p->cr = key == '\r';
	if(p->cr || key == '\n'){
		if(editinsert(&p->text, ' '))
			p->text.rune[p->text.length-1] = '\n';
		else
			p->state = PasteDrain;
	}else if(!editinsert(&p->text, key))
		p->state = PasteDrain;
	return PasteHeld;
}

/* Feed command names or directory entries one at a time. Only extend
 * unquoted tokens with a common, shell-safe suffix. */
typedef struct EditMatch EditMatch;
struct EditMatch {
	Editline suffix;
	int found;
};

static void
editcandidate(EditMatch *m, Editline *line, int start, int *name, int n)
{
	int i, k, c;

	if(start < 0 || start > line->cursor || n > 1024)
		return;
	k = line->cursor - start;
	if(n < k)
		return;
	for(i = 0; i < k; i++)
		if(line->rune[start+i] != name[i])
			return;
	for(i = k; i < n; i++){
		c = name[i];
		if(!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		|| (c >= '0' && c <= '9') || c == '-' || c == '_'
		|| c == '.' || c == '/'))
			break;
		if(m->found && (i-k >= m->suffix.length || m->suffix.rune[i-k] != c))
			break;
		m->suffix.rune[i-k] = c;
	}
	m->suffix.length = i-k;
	m->found = 1;
}

static int
editcomplete(EditMatch *m, Editline *line)
{
	int i;

	if(!m->found || !m->suffix.length || m->suffix.length > 1024-line->length)
		return 0;
	for(i = 0; i < m->suffix.length; i++)
		editinsert(line, m->suffix.rune[i]);
	return 1;
}
