#include "cb.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>

#include "pool.h"

#define RX_MAX (64 * 1024) // give up growing past this per conn

typedef struct
{
    uint8_t *buf;
    size_t len;
    size_t cap;
    bool matched;
    cb_on_match_fn on_match;
    void *match_ud;
} http_state_t;

static char g_path[256] = "/";
static pcre2_code *g_re = NULL;
static pcre2_match_data *g_md = NULL; // loop thread only, reused per match

#define IP_FMT_ARGS(c) \
    MAUI_IP_ARG(ntohl((c)->peer.sin_addr.s_addr)), ntohs((c)->peer.sin_port)

bool cb_init(const cb_opts_t *opts)
{
    snprintf(g_path, sizeof g_path, "%s", opts->path ? opts->path : "/");

    if (opts->pat == NULL)
    {
        return true; // probe only, no match
    }

    int err;
    PCRE2_SIZE erroff;
    g_re = pcre2_compile((PCRE2_SPTR)opts->pat, PCRE2_ZERO_TERMINATED, 0,
                         &err, &erroff, NULL);
    if (g_re == NULL)
    {
        PCRE2_UCHAR msg[256];
        pcre2_get_error_message(err, msg, sizeof msg);
        fprintf(stderr, "bad pattern at offset %zu: %s\n", (size_t)erroff, msg);
        return false;
    }
    g_md = pcre2_match_data_create_from_pattern(g_re, NULL);
    if (g_md == NULL)
    {
        pcre2_code_free(g_re);
        g_re = NULL;
        return false;
    }
    return true;
}

void cb_shutdown(void)
{
    pcre2_match_data_free(g_md);
    pcre2_code_free(g_re);
    g_md = NULL;
    g_re = NULL;
}

void *cb_ud_new(cb_on_match_fn on_match, void *match_ud)
{
    http_state_t *st = calloc(1, sizeof *st);
    if (st != NULL)
    {
        st->on_match = on_match;
        st->match_ud = match_ud;
    }
    return st;
}

static void on_connect(maui_conn_t *c)
{
    char req[1024];
    int n = snprintf(req, sizeof req,
                     "GET %s HTTP/1.1\r\n"
                     "Host: " MAUI_IP_FMT "\r\n"
                     "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                     "AppleWebKit/537.36 (KHTML, like Gecko) "
                     "Chrome/160.0.0.0 Safari/537.36\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     g_path,
                     MAUI_IP_ARG(ntohl(c->peer.sin_addr.s_addr)));

    printf(MAUI_IP_FMT ":%u connected\n", IP_FMT_ARGS(c));

    if (n < 0 || (size_t)n >= sizeof req ||
        maui_conn_send(c, req, (size_t)n) != 0)
    {
        maui_conn_close(c, UV_ECANCELED);
    }
}

static size_t on_recv(maui_conn_t *c, const uint8_t *data, size_t len)
{
    http_state_t *st = c->ud;

    if (st->len + len > st->cap)
    {
        size_t cap = st->cap ? st->cap * 2 : 4096;
        while (cap < st->len + len)
        {
            cap *= 2;
        }
        if (cap > RX_MAX)
        {
            cap = RX_MAX;
        }
        if (cap <= st->len)
        {
            return len; // full, drop on the floor
        }
        uint8_t *p = realloc(st->buf, cap);
        if (p == NULL)
        {
            return 0; // let conn.c's own rx buffer fill and close us
        }
        st->buf = p;
        st->cap = cap;
    }

    size_t take = st->cap - st->len;
    if (take > len)
    {
        take = len;
    }
    memcpy(st->buf + st->len, data, take);
    st->len += take;

    if (g_re != NULL && !st->matched)
    {
        int rc = pcre2_match(g_re, (PCRE2_SPTR)st->buf, st->len, 0, 0, g_md,
                             NULL);
        if (rc > 0)
        {
            st->matched = true;
            printf(MAUI_IP_FMT ":%u MATCH\n", IP_FMT_ARGS(c));
            if (st->on_match != NULL)
            {
                st->on_match(c, st->match_ud);
            }
        }
    }
    return len; // always claim the whole thing, overflow just gets dropped above
}

static void on_close(maui_conn_t *c, int err)
{
    http_state_t *st = c->ud;

    if (err == 0 || err == UV_EOF)
    {
        printf(MAUI_IP_FMT ":%u answered%s\n", IP_FMT_ARGS(c),
               st->matched ? " (matched)" : "");
    }

    free(st->buf);
    free(st);
}

const maui_conn_cbs_t cbs = {
    .on_connect = on_connect,
    .on_recv = on_recv,
    .on_close = on_close,
};
