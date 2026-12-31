#ifndef MAUI_MGR_H
#define MAUI_MGR_H

#include "conn.h"

typedef struct
{
    uint32_t ip;   // host byte order, 0x01010101 = 1.1.1.1
    uint16_t port; // host byte order
} peer_t;

typedef struct maui_connmgr maui_connmgr_t;

// runs on the loop thread for every dequeued peer
typedef void (*connmgr_entry_fn)(maui_connmgr_t *m, peer_t peer, void *ud);

typedef struct
{
    size_t max_conns;
    connmgr_entry_fn on_entry;  // required, picks cbs per conn
    void *entry_ud;             // handed to on_entry
    const peer_t *peers;        // optional starting entries
    size_t npeers;
} connmgr_cfg_t;

struct maui_connmgr
{
    connmgr_cfg_t cfg;
    maui_conn_t **conns; // NULL = free slot
    size_t max_conns;
    size_t count;
    uv_loop_t loop;
    uv_async_t wake;
    uv_mutex_t lock; // guards queue, qlen, qcap, stopping
    peer_t *queue;
    size_t qlen;
    size_t qcap;
    int stopping;
};

// thread != NULL: runs in a new thread and returns right away
// thread == NULL: blocks right here until stopped and drained
int connmgr_start(maui_connmgr_t *m, const connmgr_cfg_t *cfg,
                  uv_thread_t *thread);
// always call once after a successful start: joins and frees
void connmgr_wait(maui_connmgr_t *m, uv_thread_t *thread);

// safe from any thread
int connmgr_on_new_entry(maui_connmgr_t *m, peer_t peer);
void connmgr_stop(maui_connmgr_t *m);

// loop thread only (on_entry and conn callbacks)
// cbs and ud are this conn's own, both must outlive it
int connmgr_connect(maui_connmgr_t *m, peer_t peer,
                    const maui_conn_cbs_t *cbs, void *ud);
int connmgr_set_max_conn(maui_connmgr_t *m, size_t n);

#endif
