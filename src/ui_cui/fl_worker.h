/* fl_worker.h - one background thread that runs blocking core calls (HTTP)
 * so the CUI frame loop never blocks. One job at a time: the UI submits a
 * job, keeps drawing (it does not touch the shared core state while busy),
 * and picks up the result with fl_worker_take_done(). */
#ifndef FL_WORKER_H
#define FL_WORKER_H

#include <pthread.h>

typedef void (*fl_job_fn)(void *arg);

typedef struct fl_worker {
    pthread_t thread;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    fl_job_fn fn;
    void *arg;
    int busy;      /* a job is queued or running */
    int done;      /* a job finished and was not taken yet */
    int quit;
    int started;
} fl_worker;

int  fl_worker_start(fl_worker *w);
void fl_worker_stop(fl_worker *w);          /* waits for the running job */
int  fl_worker_submit(fl_worker *w, fl_job_fn fn, void *arg);   /* -1 when busy */
int  fl_worker_busy(fl_worker *w);
int  fl_worker_take_done(fl_worker *w);     /* 1 once per finished job */

#endif
