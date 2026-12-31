#include "mgr.h"

#include <stdlib.h>

static void forget(maui_conn_t *c)
{
    maui_connmgr_t *m = c->owner;
    for (size_t i = 0; i < m->max_conns; i++)
    {
        if (m->conns[i] == c)
        {
            m->conns[i] = NULL;
            m->count--;
            return;
        }
    }
}

int connmgr_connect(maui_connmgr_t *m, peer_t peer,
                    const maui_conn_cbs_t *cbs, void *ud)
{
    size_t i = 0;
    while (i < m->max_conns && m->conns[i] != NULL)
    {
        i++;
    }
    if (i == m->max_conns)
    {
        return UV_ENOBUFS;
    }
    maui_conn_t *c = maui_conn_new(&m->loop, cbs, ud);
    if (c == NULL)
    {
        return UV_ENOMEM;
    }
    m->conns[i] = c;
    m->count++;
    c->owner = m;
    c->on_free = forget;

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(peer.ip);
    addr.sin_port = htons(peer.port);

    int rc = maui_conn_connect(c, &addr);
    if (rc != 0)
    {
        maui_conn_close(c, rc);
    }
    return rc;
}

int connmgr_set_max_conn(maui_connmgr_t *m, size_t n)
{
    if (n == 0 || n < m->count)
    {
        return UV_EINVAL;
    }
    size_t used = 0; // pack live ones to the front
    for (size_t i = 0; i < m->max_conns; i++)
    {
        maui_conn_t *c = m->conns[i];
        m->conns[i] = NULL;
        if (c != NULL)
        {
            m->conns[used++] = c;
        }
    }
    maui_conn_t **p = realloc(m->conns, n * sizeof *p);
    if (p == NULL)
    {
        return UV_ENOMEM;
    }
    for (size_t i = used; i < n; i++)
    {
        p[i] = NULL;
    }
    m->conns = p;
    m->max_conns = n;
    return 0;
}

static void on_wake(uv_async_t *h)
{
    maui_connmgr_t *m = h->data;
    uv_mutex_lock(&m->lock);
    peer_t *q = m->queue; // steal the whole queue
    size_t n = m->qlen;
    m->queue = NULL;
    m->qlen = m->qcap = 0;
    int stopping = m->stopping;
    uv_mutex_unlock(&m->lock);

    for (size_t i = 0; i < n; i++)
    {
        m->cfg.on_entry(m, q[i], m->cfg.entry_ud);
    }
    free(q);
    if (stopping && !uv_is_closing((uv_handle_t *)h))
    {
        uv_close((uv_handle_t *)h, NULL);
    }
}

int connmgr_on_new_entry(maui_connmgr_t *m, peer_t peer)
{
    int rc = 0;
    uv_mutex_lock(&m->lock);
    if (m->stopping)
    {
        rc = UV_ECANCELED;
    }
    else if (m->qlen == m->qcap)
    {
        size_t cap = m->qcap ? m->qcap * 2 : 8;
        peer_t *q = realloc(m->queue, cap * sizeof *q);
        if (q == NULL)
        {
            rc = UV_ENOMEM;
        }
        else
        {
            m->queue = q;
            m->qcap = cap;
        }
    }
    if (rc == 0)
    {
        m->queue[m->qlen++] = peer;
        uv_async_send(&m->wake);
    }
    uv_mutex_unlock(&m->lock);
    return rc;
}

void connmgr_stop(maui_connmgr_t *m)
{
    uv_mutex_lock(&m->lock);
    if (!m->stopping)
    {
        m->stopping = 1;
        uv_async_send(&m->wake);
    }
    uv_mutex_unlock(&m->lock);
}

static void run(void *arg)
{
    maui_connmgr_t *m = arg;
    uv_run(&m->loop, UV_RUN_DEFAULT);
}

static void teardown(maui_connmgr_t *m)
{
    uv_loop_close(&m->loop);
    uv_mutex_destroy(&m->lock);
    free(m->queue);
    free(m->conns);
}

int connmgr_start(maui_connmgr_t *m, const connmgr_cfg_t *cfg,
                  uv_thread_t *thread)
{
    if (cfg->on_entry == NULL)
    {
        return UV_EINVAL;
    }
    *m = (maui_connmgr_t){.cfg = *cfg};
    int rc = connmgr_set_max_conn(m, cfg->max_conns);
    if (rc != 0)
    {
        return rc;
    }
    rc = uv_mutex_init(&m->lock);
    if (rc != 0)
    {
        free(m->conns);
        return rc;
    }
    rc = uv_loop_init(&m->loop);
    if (rc != 0)
    {
        uv_mutex_destroy(&m->lock);
        free(m->conns);
        return rc;
    }
    rc = uv_async_init(&m->loop, &m->wake, on_wake);
    if (rc != 0)
    {
        teardown(m);
        return rc;
    }
    m->wake.data = m;

    for (size_t i = 0; rc == 0 && i < cfg->npeers; i++)
    {
        rc = connmgr_on_new_entry(m, cfg->peers[i]);
    }
    if (rc == 0 && thread != NULL)
    {
        rc = uv_thread_create(thread, run, m);
    }
    if (rc != 0)
    {
        uv_close((uv_handle_t *)&m->wake, NULL);
        run(m);
        teardown(m);
        return rc;
    }
    if (thread == NULL)
    {
        run(m);
    }
    return 0;
}

void connmgr_wait(maui_connmgr_t *m, uv_thread_t *thread)
{
    if (thread != NULL)
    {
        uv_thread_join(thread);
    }
    teardown(m);
}
