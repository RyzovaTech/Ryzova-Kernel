/* SPDX-License-Identifier: GPL-3.0-only */
/* Native launcher only. hjfs schedules ORCLOSE removal on a worker.
 * A successful close can precede the directory change. Wait for our
 * Qid to leave the name before ordering the directory sync request.
 * Never unlink a marker, even when the original owner seems gone. */
static int
hjfs_release(int marker, char *path)
{
    Dir *held, *current;
    int i, replaced;

    held=dirfstat(marker);
    if(close(marker)<0 || !held){
        free(held);
        return 0;
    }
    for(i=0;i<100;i++){
        current=dirstat(path);
        if(!current){
            int gone=host_error()==-2;
            free(held);
            return gone;
        }
        /* Another launcher may already hold the directory. */
        replaced=current->qid.path!=held->qid.path;
        if(current->type!=held->type || current->dev!=held->dev){
            free(current);
            free(held);
            return 0;
        }
        free(current);
        if(replaced){
            free(held);
            return 1;
        }
        if(i<99)sleep(10);
    }
    free(held);
    return 0;
}
