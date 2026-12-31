#ifndef MAUI_POOL_H
#define MAUI_POOL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define MAUI_IP_FMT "%u.%u.%u.%u"
#define MAUI_IP_ARG(ip) \
    (unsigned int)(((ip) >> 24) & 0xFFU), \
    (unsigned int)(((ip) >> 16) & 0xFFU), \
    (unsigned int)(((ip) >> 8)  & 0xFFU), \
    (unsigned int)((ip) & 0xFFU)

typedef struct
{
    uint32_t start;
    uint32_t end;
    uint64_t prefix_idx;
}
maui_ip_range_t;

typedef struct
{
    maui_ip_range_t *items;
    size_t           count;
    size_t           cap;
}
maui_ip_range_list_t;

typedef struct
{
    uint16_t *items;
    size_t    count;
    size_t    cap;
}
maui_port_list_t;

typedef struct
{
    uint32_t             raw_start;
    uint32_t             raw_end;

    maui_ip_range_list_t excludes;
    maui_ip_range_list_t ranges;
    maui_port_list_t     ports;

    uint64_t             total_ips;
    uint64_t             total_targets;
    uint64_t             seed;
    uint64_t             cursor;
    uint64_t             blackrock_a;
    uint64_t             blackrock_b;
    bool                 compiled;
}
maui_pool_t;

typedef struct maui_pool_overlap_iter maui_pool_overlap_iter_t;

bool maui_pool_init(maui_pool_t *pool, const char *cidr, const char *ports);
bool maui_pool_exclude(maui_pool_t *pool, const char *cidr);
bool maui_pool_includes(maui_pool_t *pool, uint32_t addr, uint32_t netmask);
bool maui_pool_next_overlap(maui_pool_t *pool, uint32_t addr, uint32_t netmask, maui_pool_overlap_iter_t **it, uint32_t *out_addr);
bool maui_pool_next(maui_pool_t *pool, uint32_t *out_ip, uint16_t *out_port);
bool maui_pool_next_asu8arr(maui_pool_t *pool, uint8_t out_ip[4], uint16_t *out_port);
void maui_pool_clear(maui_pool_t *pool);
bool maui_pool_compile(maui_pool_t *pool);
bool maui_pool_exclude_reserved(maui_pool_t *pool);

#endif
