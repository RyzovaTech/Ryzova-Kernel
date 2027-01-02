/* SPDX-License-Identifier: GPL-3.0-only */
/* Read endpoint-zero control records only. A plan names ports, never
 * permissions. H18 revalidates the roots and H16 reviews each attachment. */
#ifdef H9_NATIVE
#include <u.h>
#include <libc.h>
#else
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define snprint snprintf
#define print printf
#endif
#include "h19.h"
#ifdef H26_RUNTIME
#include "../h26/h26.h"
#endif
#ifdef H27_RUNTIME
#include "../h27/h27.h"
#endif
#ifdef H28_RUNTIME
#include "../h28/h28.h"
#endif

#ifdef H29_RUNTIME
#include "../h29/h29.h"
#endif

#ifdef H34_RUNTIME
#include "../h34/h34.h"
enum { MaxRows = H15MaxUsb };
static int surveying;
#else
enum { MaxRows = H10Ports };
#endif

#ifdef H35_RUNTIME
#include "../h35/h35.h"
typedef H35Port Row;
typedef H35Frame Inventory;
#else
typedef struct Row Row;
struct Row {
	int id, hub, port, physical, address;
#ifdef H22_RUNTIME
	int busy;
#endif
};
typedef struct Inventory Inventory;
struct Inventory {
	int count;
	int roots[128];
	Row row[MaxRows];
};
#endif

static Inventory first, current;
#ifdef H22_RUNTIME
static int rechecking;
#endif

/* Only accept the kernel header. Never interpret peripheral text as
 * a port or controller identifier. h18ports checks root metadata. */
static int
position(char *line, Row *r, int *busy)
{
	static char *key[] = {
		"speed", "maxpkt", "ntds", "pollival", "samplesz", "hz", "uframes",
		"hub", "port", "rootport", "addr",
	};
	char buf[H15Line], *field[H9Fields], *p;
	int i;

	p = strchr(line, '\n');
	if(!p || p-line >= H15Line-1 || p == line || p[-1] == ' ')
		return 0;
	memcpy(buf, line, p-line+1);
	buf[p-line+1] = 0;
	if(!h9fields(buf, &r->hub, &r->port, busy, field))
		return 0;
	for(i = 0; i < 11; i++)
		if(strcmp(field[3+2*i], key[i]))
			return 0;
	if(strcmp(field[4], "low") && strcmp(field[4], "full") &&
	   strcmp(field[4], "high") && strcmp(field[4], "super"))
		return 0;
	for(i = 6; i <= 16; i += 2)
		if(!h6address(field[i]) && strcmp(field[i], "0") && !(i == 6 && !strcmp(field[i], "512")))
			return 0;
	if(!r->hub)
		return !strcmp(field[22], "0") && !strcmp(field[24], "0");
	r->physical = h6address(field[22]);
	r->address = h6address(field[24]);
	return r->physical >= r->port && r->address > 0;
}

/* The H15 walker bounds the directory traversal. Save a canonical
 * ordering so changes in directory iteration cannot change slot IDs. */
int
h15record(int bus, int id, char *line)
{
	Row r, *a;
	int i, busy;

	if(bus != H15Usb || id < 1 || id > 127 || current.roots[id] ||
	   !line || strlen(line) >= H15Line-1 || !position(line, &r, &busy))
		return 0;
	for(i = 0; i < current.count; i++)
		if(current.row[i].id == id)
			return 0;
	if(!r.hub){
		current.roots[id] = h18ports(line);
		return current.roots[id] > 0;
	}
#ifdef H22_RUNTIME
	/* Sibling brokers can pin their devices only after startup. */
	r.busy = busy;
#ifdef H34_RUNTIME
	/* Only the survey accepts busy ports and a larger inventory. */
	if(current.count >= MaxRows || (!surveying && ((busy && !rechecking) || current.count >= H10Ports)))
#else
	if((busy && !rechecking) || current.count == H10Ports)
#endif
#else
	if(busy || current.count == H10Ports)
#endif
		return 0;
	r.id = id;
	for(i = current.count; i; i--){
		a = &current.row[i-1];
		if(a->hub < r.hub)
			break;
		if(a->hub == r.hub){
			if(a->port == r.port)
				return 0;
			if(a->port < r.port)
				break;
		}
		current.row[i] = *a;
	}
	current.row[i] = r;
	current.count++;
	return 1;
}

static int
snapshot(void)
{
	Row *r, *prev;
	int i;

	memset(&current, 0, sizeof current);
	if(!h15walk(H15Usb))
		return 0;
	for(i = 0; i < current.count; i++){
		r = current.row+i;
		if(r->port > current.roots[r->hub])
			return 0;
		if(i > 0){
			prev = r-1;
			if(prev->hub == r->hub && r->physical-prev->physical < r->port-prev->port)
				return 0;
		}
	}
	return 1;
}

static int
stable(void)
{
	if(!snapshot())
		return 0;
	first = current;
	return snapshot() && !memcmp(&first, &current, sizeof first);
}

#ifdef H22_RUNTIME
/* h9find skips busy or unreadable entries. It cannot prove vacancy.
 * Require two complete, stable walks, the original root inventory and
 * no new port mappings. Never overwrite the original launch plan. */
int
h22vacant(int hub, int port)
{
	Inventory check;
	Row *a, *b;
	int i, j, ok;

	rechecking = 1;
	ok = snapshot();
	check = current;
	ok = ok && snapshot();
	rechecking = 0;
	if(!ok || memcmp(&check, &current, sizeof check) ||
	   memcmp(first.roots, current.roots, sizeof first.roots))
		return 0;
	for(i = 0; i < current.count; i++){
		a = current.row+i;
		if(a->hub == hub && a->port == port)
			return 0;
		for(j = 0; j < first.count; j++){
			b = first.row+j;
			if(a->hub == b->hub && a->port == b->port && a->physical == b->physical)
				break;
		}
		if(j == first.count)
			return 0;
	}
	return 1;
}
#endif

/* devusb.c rootport() maps a logical port p to the p-th set bit of
 * a root's port mask. Two roots on one HCI have disjoint masks. Thus
 * p+q physical positions must fit through max(a,b), and a != b.
 * Only a contradiction proves separation. Never guess the HCI ID. */
static int
separate(int left, int right)
{
	Row *a, *b;
	int i, j;

	if(left == right)
		return 0;
	for(i = 0; i < current.count; i++){
		a = current.row+i;
		if(a->hub != left)
			continue;
		for(j = 0; j < current.count; j++){
			b = current.row+j;
			if(b->hub == right &&
			   (a->physical == b->physical ||
			   (a->port+b->port > a->physical && a->port+b->port > b->physical)))
				return 1;
		}
	}
	return 0;
}

/* Merge every possibly shared pair, including transitive uncertainty.
 * Number the resulting components in order of their first port. */
static int
group(int *ids)
{
	int i, j, k, from, to, n, label[MaxRows];

	memset(label, 0, sizeof label);
	for(i = 0; i < current.count; i++){
		ids[i] = i;
		for(j = 0; j < i; j++){
			if(separate(current.row[i].hub, current.row[j].hub))
				continue;
			from = ids[i];
			to = ids[j];
			for(k = 0; k <= i; k++)
				if(ids[k] == from)
					ids[k] = to;
		}
	}
	n = 0;
	for(i = 0; i < current.count; i++){
		if(!label[ids[i]])
			label[ids[i]] = ++n;
		ids[i] = label[ids[i]];
	}
	return n;
}

#ifdef H34_RUNTIME
static int
surveyready(void)
{
	int i;

	if(!stable())
		return 0;
	for(i = 1; i < 128; i++)
		if(first.roots[i])
			return 1;
	return 0;
}

#ifdef H35_RUNTIME
/* Use the survey bounds and validation, with no endpoint opens. */
int
h35sample(H35Frame *out)
{
	int ok;

	surveying = 1;
	ok = surveyready() && snapshot() && !memcmp(&first, &current, sizeof first);
	surveying = 0;
	if(ok)
		*out = first;
	return ok;
}
#endif

/* Keep the full plan for grouping even if only one port is queried.
 * A failed descriptor pair has local scope. A changed walk invalidates
 * every staged observation. Never pass this plan to a supervisor. */
int
h34sample(H34Result *out, int details, int hub, int port)
{
	int i, ids[MaxRows], ok;
	H34Port *p;
	Row *r;

	memset(out, 0, sizeof *out);
	surveying = 1;
	ok = 0;
	if(!surveyready())
		goto done;
	group(ids);
	out->total = first.count;
	for(i = 0; i < first.count; i++){
		r = first.row+i;
		if(hub && (r->hub != hub || r->port != port))
			continue;
		p = out->rows+out->shown++;
		p->hub = r->hub;
		p->port = r->port;
		p->group = ids[i];
		p->busy = r->busy;
		if(details && !p->busy)
			p->readok = h26read(r->id, r->hub, r->port, &p->device);
	}
	ok = snapshot() && !memcmp(&first, &current, sizeof first);
done:
	surveying = 0;
	return ok;
}
#endif

#ifdef H26_RUNTIME
/* Stage all rows. An unreadable descriptor or a changed port plan
 * invalidates the whole inspection, including earlier devices. */
static int
inspect(int *ids, int groups)
{
	H26Device dev[H10Ports];
	Row *r;
	int i, n;
	char buf[96];

	for(i = 0; i < first.count; i++){
		r = first.row+i;
		if(!h26read(r->id, r->hub, r->port, dev+i)){
			print("H26_DENIED slot=%d unreadable, unsupported or changing descriptors\n", i+1);
			return 0;
		}
	}
	if(!snapshot() || memcmp(&first, &current, sizeof first)){
		print("H26_DENIED changing inventory\n");
		return 0;
	}
	for(i = 0; i < first.count; i++){
		r = first.row+i;
		if(!h26show(dev+i, i+1, ids[i], r->hub, r->port))
			return 0;
	}
	n = snprint(buf, sizeof buf, "H26_END ports=%d groups=%d auto-bind=no\n", i, groups);
	return n > 0 && n < (int)sizeof buf && write(1, buf, n) == n;
}
#endif

#ifdef H27_RUNTIME
enum { H19Match, H19Diagnose, H19Hardware };

/* Keep one validated registry for the whole plan, unless the operator
 * explicitly requests descriptors alone. Publish only after unlock. */
static char*
collect(H27Device *dev, H4Registry *packages)
{
	Row *r;
	int i, ok;

	if(packages && !h4lock(packages))
		return "registry";
	for(i = 0; i < first.count; i++){
		r = first.row+i;
		if(!h27read(packages, r->id, r->hub, r->port, dev+i))
			break;
	}
	ok = i == first.count && snapshot() && !memcmp(&first, &current, sizeof first);
	if(packages && !h4unlock())
		return "registry";
	if(i != first.count)
		return "descriptors";
	return ok ? 0 : "inventory";
}

#ifdef H29_RUNTIME
char*
h29sample(H29Frame *frame, int hardware)
{
	int i;
	Row *r;
	H29Location *p;
	char *error;

	if(!stable())
		return "inventory";
	/* A vanished USB namespace is not evidence of an empty bus. */
	for(i = 1; i < 128 && !first.roots[i]; i++)
		;
	if(i == 128)
		return "roots";
	error = collect(frame->dev, hardware ? 0 : &frame->registry);
	if(error)
		return error;
	memcpy(frame->roots, first.roots, sizeof first.roots);
	frame->count = first.count;
	group(frame->groups);
	for(i = 0; i < first.count; i++){
		r = first.row+i;
		p = frame->loc+i;
		p->hub = r->hub;
		p->port = r->port;
		p->physical = r->physical;
		p->address = r->address;
	}
	return 0;
}
#endif

static int
recommend(int *ids, int groups, int mode)
{
	H4Registry registry, *packages;
	H27Device dev[H10Ports];
	Row *r;
	char *error;
	int i, total, matched, n;
	char buf[128];

	packages = mode == H19Hardware ? 0 : &registry;
	error = collect(dev, packages);
	if(error && !strcmp(error, "registry")){
		if(mode == H19Match)
			print("H27_DENIED registry missing, busy or invalid\n");
		else
			print("H28_DENIED registry missing, busy or invalid. Use diagnose hardware for descriptors only.\n");
		return 0;
	}
	if(error){
		if(mode == H19Match)
			print("H27_DENIED incomplete or changing inventory\n");
		else
			print("H28_DENIED incomplete or changing inventory. Check connections and retry.\n");
		return 0;
	}
	total = matched = 0;
	for(i = 0; i < first.count; i++){
		total += dev[i].inventory.count;
		matched += dev[i].matched;
		r = first.row+i;
#ifdef H28_RUNTIME
		if(mode != H19Match){
			if(!h28show(dev+i, packages, i+1, ids[i], r->hub, r->port))
				return 0;
			continue;
		}
#endif
		if(!h27show(dev+i, i+1, ids[i], r->hub, r->port))
			return 0;
	}
	if(mode == H19Match)
		n = snprint(buf, sizeof buf, "H27_END ports=%d groups=%d interfaces=%d candidates=%d auto-bind=no\n",
			i, groups, total, matched);
	else
		n = snprint(buf, sizeof buf, "H28_END mode=%s ports=%d groups=%d interfaces=%d candidates=%d auto-bind=no\n",
			packages ? "installed" : "hardware", i, groups, total, matched);
	return n > 0 && n < (int)sizeof buf && write(1, buf, n) == n;
}
#endif

static int
validcommand(int argc, char **argv)
{
#ifdef H28_RUNTIME
	if(argc >= 2 && !strcmp(argv[1], "diagnose"))
		return argc == 2 || (argc == 3 && !strcmp(argv[2], "hardware"));
#endif
	if(argc != 2)
		return 0;
#ifdef H27_RUNTIME
	if(!strcmp(argv[1], "match"))
		return 1;
#endif
#ifdef H26_RUNTIME
	if(!strcmp(argv[1], "inspect"))
		return 1;
#endif
	return !strcmp(argv[1], "scan") || !strcmp(argv[1], "guard");
}

int
h3main(int argc, char **argv)
{
	int i, n, groups, ids[H10Ports];
	char *args[3+3*H10Ports], values[3*H10Ports][8], buf[128];
	Row *r;

#ifdef H35_RUNTIME
	if(argc == 3 && !strcmp(argv[1], "survey") && !strcmp(argv[2], "watch") && h8dedicated())
		return h35watch();
#endif
#ifdef H34_RUNTIME
	if(argc >= 2 && !strcmp(argv[1], "survey"))
		return h34survey(argc, argv);
#endif
#ifdef H29_RUNTIME
	if(argc >= 2 && !strcmp(argv[1], "watch")){
		if((argc != 2 && (argc != 3 || strcmp(argv[2], "hardware"))) || !h8dedicated()){
			print("H29_DENIED use watch [hardware] in dedicated USB guest\n");
			return 0;
		}
		return h29watch(argc == 3);
	}
#endif
	if(!validcommand(argc, argv) || !h8dedicated()){
#ifdef H28_RUNTIME
		print("H19_DENIED use diagnose [hardware], match, inspect, scan or guard in dedicated USB guest\n");
#else
#ifdef H27_RUNTIME
		print("H19_DENIED use match, inspect, scan or guard in dedicated USB guest\n");
#else
#ifdef H26_RUNTIME
		print("H19_DENIED use inspect, scan or guard in dedicated USB guest\n");
#else
		print("H19_DENIED use scan or guard in dedicated USB guest\n");
#endif
#endif
#endif
		return 0;
	}
	if(!stable())
		goto invalid;
	groups = group(ids);
#ifdef H28_RUNTIME
	if(!strcmp(argv[1], "diagnose"))
		return recommend(ids, groups, argc == 3 ? H19Hardware : H19Diagnose);
#endif
#ifdef H27_RUNTIME
	if(!strcmp(argv[1], "match"))
		return recommend(ids, groups, H19Match);
#endif
#ifdef H26_RUNTIME
	if(!strcmp(argv[1], "inspect"))
		return inspect(ids, groups);
#endif
	args[0] = argv[0];
	args[1] = "guard";
	for(i = 0; i < current.count; i++){
		r = current.row+i;
		n = snprint(buf, sizeof buf, "H19_SLOT slot=%d group=%d hub=%d port=%d rootport=%d id=%d\n",
			i+1, ids[i], r->hub, r->port, r->physical, r->id);
		if(n <= 0 || n >= (int)sizeof buf || write(1, buf, n) != n)
			return 0;
		args[2+3*i] = values[3*i];
		args[3+3*i] = values[3*i+1];
		args[4+3*i] = values[3*i+2];
		snprint(args[2+3*i], 8, "%d", ids[i]);
		snprint(args[3+3*i], 8, "%d", r->hub);
		snprint(args[4+3*i], 8, "%d", r->port);
	}
	args[2+3*i] = 0;
	n = snprint(buf, sizeof buf, "H19_PLAN ports=%d groups=%d auto-bind=no\n", i, groups);
	if(n <= 0 || n >= (int)sizeof buf || write(1, buf, n) != n)
		return 0;
	if(!strcmp(argv[1], "scan"))
		return 1;
	if(!current.count){
		print("H19_DENIED no attached ports\n");
		return 0;
	}
	return h19manage(2+3*current.count, args);
invalid:
	print("H19_DENIED incomplete, unsupported or changing USB inventory\n");
	return 0;
}
