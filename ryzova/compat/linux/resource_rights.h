/* SPDX-License-Identifier: GPL-3.0-only */
/* Shared by the syscall dispatcher and the standalone VM. */
static int resource_rights(RyzLinuxProcess *p,unsigned int i,unsigned int rights)
{
    RyzLinuxWorld *w=p->world;const RyzFsMount *m=&w->resources->mounts[i];unsigned int bit=1U<<i;
    if((w->resource_revoked&bit) || ((rights&1) && !(p->fs_read_mask&bit)) || ((rights&2) && !(p->fs_write_mask&bit)) || (rights & ~m->rights))return -13;
    if(m->allowed && !m->allowed(m->context,rights)){w->resource_revoked|=bit;return -13;}
    return 0;
}
