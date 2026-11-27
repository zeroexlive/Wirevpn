#include "fl_worker.h"

#include <string.h>

static void *run(void *p) {
    fl_worker *w = p;
    pthread_mutex_lock(&w->mu);
    for (;;) {
        while (!w->quit && !w->fn) pthread_cond_wait(&w->cv, &w->mu);
        if (w->quit) break;
        fl_job_fn fn = w->fn;
        void *arg = w->arg;
        pthread_mutex_unlock(&w->mu);
        fn(arg);
        pthread_mutex_lock(&w->mu);
        w->fn = NULL;
        w->arg = NULL;
        w->busy = 0;
        w->done = 1;
    }
    pthread_mutex_unlock(&w->mu);
    return NULL;
}

int fl_worker_start(fl_worker *w) {
    memset(w, 0, sizeof *w);
    if (pthread_mutex_init(&w->mu, NULL)) return -1;
    if (pthread_cond_init(&w->cv, NULL)) { pthread_mutex_destroy(&w->mu); return -1; }
    if (pthread_create(&w->thread, NULL, run, w)) {
        pthread_cond_destroy(&w->cv);
        pthread_mutex_destroy(&w->mu);
        return -1;
    }
    w->started = 1;
    return 0;
}

void fl_worker_stop(fl_worker *w) {
    if (!w->started) return;
    pthread_mutex_lock(&w->mu);
    w->quit = 1;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
    pthread_join(w->thread, NULL);   /* an in-flight HTTP call ends by its own timeout */
    pthread_cond_destroy(&w->cv);
    pthread_mutex_destroy(&w->mu);
    w->started = 0;
}

int fl_worker_submit(fl_worker *w, fl_job_fn fn, void *arg) {
    pthread_mutex_lock(&w->mu);
    if (w->busy) { pthread_mutex_unlock(&w->mu); return -1; }
    w->fn = fn;
    w->arg = arg;
    w->busy = 1;
    w->done = 0;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
    return 0;
}

int fl_worker_busy(fl_worker *w) {
    pthread_mutex_lock(&w->mu);
    int b = w->busy;
    pthread_mutex_unlock(&w->mu);
    return b;
}

int fl_worker_take_done(fl_worker *w) {
    pthread_mutex_lock(&w->mu);
    int d = w->done;
    w->done = 0;
    pthread_mutex_unlock(&w->mu);
    return d;
}
