#include <stdio.h>

#include "args.h"
#include "log.h"
#include "cb.h"
#include "mgr.h"
#include "pool.h"
#include "producer.h"

static FILE *g_hits;

static void on_match(maui_conn_t *c, void *ud)
{
    (void)ud;
    uint32_t ip = ntohl(c->peer.sin_addr.s_addr);
    unsigned port = ntohs(c->peer.sin_port);

    printf(MAUI_IP_FMT ":%u HIT\n", MAUI_IP_ARG(ip), port);
    fprintf(g_hits, MAUI_IP_FMT ":%u\n", MAUI_IP_ARG(ip), port);
    fflush(g_hits);
}

static void on_entry(maui_connmgr_t *m, peer_t peer, void *ud)
{
    connmgr_connect(m, peer, &cbs, cb_ud_new(on_match, ud));
}

int main(int argc, char **argv)
{
    maui_args_t a;
    if (!maui_args_parse(&a, argc, argv))
    {
        return 1;
    }
    LOG_INFO("args: cidr=%s ports=%s maxconn=%zu path=%s pat=%s", a.cidr,
             a.ports, a.max_conn, a.path, a.pat ? a.pat : "(none)");

    cb_opts_t copts = {.path = a.path, .pat = a.pat};
    if (!cb_init(&copts))
    {
        LOG_ERROR("bad --pat regex");
        return 1;
    }

    maui_pool_t pool;
    if (!maui_pool_init(&pool, a.cidr, a.ports) ||
        !maui_pool_exclude_reserved(&pool) ||
        !maui_pool_compile(&pool))
    {
        LOG_ERROR("bad pool config: cidr=%s ports=%s", a.cidr, a.ports);
        return 1;
    }
    LOG_INFO("pool compiled: %llu targets", (unsigned long long)pool.total_targets);

    g_hits = fopen("hits.txt", "a");
    if (!g_hits)
    {
        perror("hits.txt");
        return 1;
    }

    maui_connmgr_t m;
    uv_thread_t loop_thread, producer_thread;
    connmgr_cfg_t cfg = {
        .max_conns = a.max_conn,
        .on_entry = on_entry,
    };

    if (connmgr_start(&m, &cfg, &loop_thread) != 0)
    {
        LOG_ERROR("connmgr_start failed");
        return 1;
    }
    LOG_INFO("connmgr started, max_conns=%zu", cfg.max_conns);

    producer_cfg_t pcfg = {.mgr = &m, .pool = &pool};
    uv_thread_create(&producer_thread, producer_run, &pcfg);
    LOG_DEBUG("producer thread started");

    uv_thread_join(&producer_thread);
    LOG_INFO("producer drained, waiting for in-flight conns");
    connmgr_wait(&m, &loop_thread);
    fclose(g_hits);
    maui_pool_clear(&pool);
    cb_shutdown();
    LOG_INFO("done");
    return 0;
}