#include "pool.h"
#include "platform.h"
#include "log.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

struct maui_pool_overlap_iter
{
    size_t   idx;
    uint32_t cur_ip;
    uint32_t query_end;
};

static struct maui_pool_overlap_iter g_overlap_iter;

static uint64_t isqrt64(uint64_t n)
{
    if (n < 2ULL)
    {
        return n;
    }

    uint64_t x = n;
    uint64_t y = (x + 1ULL) >> 1;
    while (y < x)
    {
        x = y;
        y = (x + n / x) >> 1;
    }
    return x;
}

static bool cidr_bounds(uint32_t ip, uint8_t prefix, uint32_t *out_start, uint32_t *out_end)
{
    if (prefix > 32)
    {
        return false;
    }

    if (prefix == 0)
    {
        *out_start = 0;
        *out_end   = 0xFFFFFFFFU;
    }
    else
    {
        uint32_t mask = 0xFFFFFFFFU << (32 - prefix);
        *out_start    = ip & mask;
        *out_end      = *out_start | ~mask;
    }

    return true;
}

static bool parse_cidr(const char *cidr, uint32_t *out_start, uint32_t *out_end)
{
    unsigned int b1, b2, b3, b4, prefix;

    if (!cidr)
    {
        LOG_ERROR("CIDR string is NULL");
        return false;
    }

    int matched = sscanf(cidr, "%u.%u.%u.%u/%u", &b1, &b2, &b3, &b4, &prefix);
    if (matched == 4)
    {
        prefix = 32;
    }
    else if (matched != 5)
    {
        LOG_ERROR("Failed to parse CIDR '%s'", cidr);
        return false;
    }

    if (b1 > 255 || b2 > 255 || b3 > 255 || b4 > 255 || prefix > 32)
    {
        LOG_ERROR("CIDR octets or prefix out of bounds: '%s'", cidr);
        return false;
    }

    uint32_t ip = (b1 << 24) | (b2 << 16) | (b3 << 8) | b4;
    return cidr_bounds(ip, (uint8_t)prefix, out_start, out_end);
}

static bool parse_ports(const char *port_spec, maui_port_list_t *out_ports)
{
    uint8_t bitmap[65536];
    memset(bitmap, 0, sizeof(bitmap));

    if (!port_spec || port_spec[0] == '\0')
    {
        memset(bitmap, 1, sizeof(bitmap));
    }
    else
    {
        const char *p = port_spec;
        while (*p != '\0')
        {
            while (*p == ' ' || *p == '\t' || *p == ',')
            {
                p++;
            }
            if (*p == '\0')
            {
                break;
            }

            char *endptr = NULL;
            unsigned long start = strtoul(p, &endptr, 10);
            if (endptr == p || start > 65535UL)
            {
                LOG_ERROR("Invalid port token in '%s'", port_spec);
                return false;
            }

            unsigned long end = start;
            if (*endptr == '-')
            {
                p = endptr + 1;
                end = strtoul(p, &endptr, 10);
                if (endptr == p || end > 65535UL || end < start)
                {
                    LOG_ERROR("Invalid port range in '%s'", port_spec);
                    return false;
                }
            }

            if (*endptr != '\0' && *endptr != ',' && *endptr != ' ' && *endptr != '\t')
            {
                LOG_ERROR("Unexpected character in port spec '%s'", port_spec);
                return false;
            }

            for (unsigned long port = start; port <= end; port++)
            {
                bitmap[port] = 1;
            }

            p = endptr;
        }
    }

    size_t count = 0;
    for (size_t i = 0; i < 65536; i++)
    {
        if (bitmap[i])
        {
            count++;
        }
    }

    if (count == 0)
    {
        LOG_ERROR("Port specification '%s' produced 0 ports", port_spec ? port_spec : "");
        return false;
    }

    uint16_t *ports = (uint16_t *)malloc(count * sizeof(uint16_t));
    if (!ports)
    {
        LOG_ERROR("Out of memory allocating %zu ports", count);
        return false;
    }

    size_t idx = 0;
    for (size_t i = 0; i < 65536; i++)
    {
        if (bitmap[i])
        {
            ports[idx++] = (uint16_t)i;
        }
    }

    out_ports->items = ports;
    out_ports->count = count;
    out_ports->cap   = count;
    return true;
}

static int cmp_range(const void *a, const void *b)
{
    const maui_ip_range_t *ra = (const maui_ip_range_t *)a;
    const maui_ip_range_t *rb = (const maui_ip_range_t *)b;

    if (ra->start < rb->start)
    {
        return -1;
    }
    if (ra->start > rb->start)
    {
        return 1;
    }
    if (ra->end < rb->end)
    {
        return -1;
    }
    if (ra->end > rb->end)
    {
        return 1;
    }
    return 0;
}

static size_t normalize_ranges(maui_ip_range_list_t *list)
{
    if (list->count == 0)
    {
        return 0;
    }

    qsort(list->items, list->count, sizeof(maui_ip_range_t), cmp_range);

    size_t write = 0;
    for (size_t read = 1; read < list->count; read++)
    {
        if ((uint64_t)list->items[read].start <= (uint64_t)list->items[write].end + 1ULL)
        {
            if (list->items[read].end > list->items[write].end)
            {
                list->items[write].end = list->items[read].end;
            }
        }
        else
        {
            write++;
            list->items[write] = list->items[read];
        }
    }

    list->count = write + 1;
    return list->count;
}

static void restore_ranges(maui_pool_t *pool, maui_ip_range_list_t ranges, uint64_t cursor)
{
    uint64_t running_ips = 0;
    for (size_t i = 0; i < ranges.count; i++)
    {
        ranges.items[i].prefix_idx = running_ips;
        running_ips += (uint64_t)(ranges.items[i].end - ranges.items[i].start) + 1ULL;
    }

    uint64_t total_targets = running_ips * (uint64_t)pool->ports.count;

    uint64_t a = isqrt64(total_targets);
    if (a == 0)
    {
        a = 1;
    }
    if (a * a < total_targets)
    {
        a++;
    }
    uint64_t b = (total_targets > 0) ? ((total_targets + a - 1ULL) / a) : 1ULL;

    pool->ranges        = ranges;
    pool->total_ips     = running_ips;
    pool->total_targets = total_targets;
    pool->cursor        = cursor;
    pool->blackrock_a   = a;
    pool->blackrock_b   = b;
    pool->compiled      = true;

    LOG_DEBUG(
        "Compiled scan pool into %zu active range(s) covering %" PRIu64 " IPs x %zu port(s) = %" PRIu64 " targets",
        ranges.count,
        running_ips,
        pool->ports.count,
        total_targets
    );
}

bool maui_pool_compile(maui_pool_t *pool)
{
    if (pool->compiled)
    {
        return pool->total_targets > 0;
    }

    size_t norm_ex_count = normalize_ranges(&pool->excludes);
    size_t max_out       = norm_ex_count + 2;

    maui_ip_range_t *out = (maui_ip_range_t *)calloc(max_out, sizeof(maui_ip_range_t));
    if (!out)
    {
        LOG_ERROR("Out of memory compiling %zu exclusion ranges", norm_ex_count);
        return false;
    }

    size_t count       = 0;
    uint64_t cur_start = pool->raw_start;
    uint64_t cur_end   = pool->raw_end;

    for (size_t i = 0; i < norm_ex_count; i++)
    {
        uint64_t ex_start = pool->excludes.items[i].start;
        uint64_t ex_end   = pool->excludes.items[i].end;

        if (ex_end < cur_start)
        {
            continue;
        }
        if (ex_start > cur_end)
        {
            break;
        }

        if (ex_start > cur_start)
        {
            out[count].start = (uint32_t)cur_start;
            out[count].end   = (uint32_t)(ex_start - 1ULL);
            count++;
        }

        if (ex_end >= cur_end)
        {
            cur_start = cur_end + 1ULL;
            break;
        }

        cur_start = ex_end + 1ULL;
    }

    if (cur_start <= cur_end)
    {
        out[count].start = (uint32_t)cur_start;
        out[count].end   = (uint32_t)cur_end;
        count++;
    }

    free(pool->excludes.items);
    pool->excludes.items = NULL;
    pool->excludes.count = 0;
    pool->excludes.cap   = 0;

    if (count == 0 || pool->ports.count == 0)
    {
        free(out);
        pool->compiled      = true;
        pool->total_ips     = 0;
        pool->total_targets = 0;
        LOG_WARN("All target IPs were excluded; pool has 0 remaining targets");
        return false;
    }

    maui_ip_range_list_t compiled_ranges = {
        .items = out,
        .count = count,
        .cap   = max_out
    };
    restore_ranges(pool, compiled_ranges, 0);
    return true;
}

static inline uint64_t blackrock_round(uint64_t r, uint64_t round, uint64_t seed)
{
    uint64_t x = r ^ seed ^ (round * 0x9E3779B97F4A7C15ULL);
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

static uint64_t blackrock_permute(const maui_pool_t *pool, uint64_t idx)
{
    uint64_t a     = pool->blackrock_a;
    uint64_t b     = pool->blackrock_b;
    uint64_t c     = idx;
    uint32_t walks = 0;

    do
    {
        uint64_t left  = c % a;
        uint64_t right = c / a;

        for (uint64_t j = 0; j < 4; j++)
        {
            uint64_t next_left  = right;
            uint64_t next_right;

            if ((j & 1ULL) == 0)
            {
                next_right = (left + blackrock_round(right, j, pool->seed)) % a;
            }
            else
            {
                next_right = (left + blackrock_round(right, j, pool->seed)) % b;
            }

            left  = next_left;
            right = next_right;
        }

        c = a * right + left;
        walks++;
    }
    while (c >= pool->total_targets);

    LOG_TRACE("Permuted index %" PRIu64 " -> %" PRIu64 " (%u cycle walks)", idx, c, walks);
    return c;
}

static inline uint32_t resolve_ip(const maui_pool_t *pool, uint64_t ip_idx)
{
    size_t lo = 0;
    size_t hi = pool->ranges.count;

    while (lo + 1 < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (pool->ranges.items[mid].prefix_idx <= ip_idx)
        {
            lo = mid;
        }
        else
        {
            hi = mid;
        }
    }

    uint64_t offset = ip_idx - pool->ranges.items[lo].prefix_idx;
    return pool->ranges.items[lo].start + (uint32_t)offset;
}

bool maui_pool_init(maui_pool_t *pool, const char *cidr, const char *ports)
{
    uint32_t start           = 0;
    uint32_t end             = 0;
    maui_port_list_t port_ls = {0};

    if (!pool || !parse_cidr(cidr, &start, &end))
    {
        return false;
    }

    if (!parse_ports(ports, &port_ls))
    {
        return false;
    }

    memset(pool, 0, sizeof(maui_pool_t));
    pool->raw_start = start;
    pool->raw_end   = end;
    pool->ports     = port_ls;
    pool->seed      = maui_pool_rand();

    LOG_DEBUG(
        "Initialized target pool for '%s' (" MAUI_IP_FMT " - " MAUI_IP_FMT ") across %zu port(s) with seed 0x%016" PRIx64,
        cidr,
        MAUI_IP_ARG(start),
        MAUI_IP_ARG(end),
        port_ls.count,
        pool->seed
    );
    return true;
}

bool maui_pool_exclude(maui_pool_t *pool, const char *cidr)
{
    if (!pool || pool->compiled)
    {
        LOG_ERROR("Cannot add exclusion after pool has started scanning");
        return false;
    }

    uint32_t start = 0;
    uint32_t end   = 0;
    if (!parse_cidr(cidr, &start, &end))
    {
        return false;
    }

    if (pool->excludes.count >= pool->excludes.cap)
    {
        size_t new_cap = (pool->excludes.cap == 0) ? 16 : (pool->excludes.cap * 2);
        maui_ip_range_t *tmp = (maui_ip_range_t *)realloc(pool->excludes.items, new_cap * sizeof(maui_ip_range_t));
        if (!tmp)
        {
            LOG_ERROR("Out of memory growing exclusion list");
            return false;
        }
        pool->excludes.items = tmp;
        pool->excludes.cap   = new_cap;
    }

    pool->excludes.items[pool->excludes.count].start      = start;
    pool->excludes.items[pool->excludes.count].end        = end;
    pool->excludes.items[pool->excludes.count].prefix_idx = 0;
    pool->excludes.count++;

    LOG_DEBUG("Added exclusion '%s' (" MAUI_IP_FMT " - " MAUI_IP_FMT ")", cidr, MAUI_IP_ARG(start), MAUI_IP_ARG(end));
    return true;
}

static bool is_valid_netmask(uint32_t netmask)
{
    uint32_t inv = ~netmask;
    return (inv & (inv + 1U)) == 0;
}

static size_t find_range_floor(const maui_ip_range_list_t *ranges, uint32_t addr)
{
    size_t lo = 0;
    size_t hi = ranges->count;

    while (lo + 1 < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (ranges->items[mid].start <= addr)
        {
            lo = mid;
        }
        else
        {
            hi = mid;
        }
    }

    return lo;
}

bool maui_pool_includes(maui_pool_t *pool, uint32_t addr, uint32_t netmask)
{
    if (!pool || !is_valid_netmask(netmask))
    {
        return false;
    }

    if (!pool->compiled && !maui_pool_compile(pool))
    {
        return false;
    }

    if (pool->ranges.count == 0)
    {
        return false;
    }

    uint32_t net_start = addr & netmask;
    uint32_t net_end   = net_start | ~netmask;

    size_t lo = find_range_floor(&pool->ranges, net_start);
    const maui_ip_range_t *r = &pool->ranges.items[lo];
    return (r->start <= net_start && r->end >= net_end);
}

bool maui_pool_next_overlap(maui_pool_t *pool, uint32_t addr, uint32_t netmask, maui_pool_overlap_iter_t **it, uint32_t *out_addr)
{
    if (!pool || !it)
    {
        return false;
    }

    if (*it == NULL)
    {
        bool fully_included = maui_pool_includes(pool, addr, netmask);

        if (!is_valid_netmask(netmask) || !pool->compiled || pool->ranges.count == 0)
        {
            return false;
        }

        uint32_t start = addr & netmask;
        uint32_t end   = start | ~netmask;
        size_t   lo    = find_range_floor(&pool->ranges, start);

        if (!fully_included)
        {
            if (pool->ranges.items[lo].end < start)
            {
                lo++;
            }

            if (lo >= pool->ranges.count || pool->ranges.items[lo].start > end)
            {
                return false;
            }
        }

        const maui_ip_range_t *r = &pool->ranges.items[lo];

        g_overlap_iter.idx       = lo;
        g_overlap_iter.cur_ip    = (r->start > start) ? r->start : start;
        g_overlap_iter.query_end = end;
        *it                      = &g_overlap_iter;
    }

    maui_pool_overlap_iter_t *cur = *it;
    const maui_ip_range_list_t *ranges = &pool->ranges;

    if (cur->idx >= ranges->count)
    {
        *it = NULL;
        return false;
    }

    const maui_ip_range_t *r      = &ranges->items[cur->idx];
    uint32_t               ip     = cur->cur_ip;
    uint32_t               ov_end = (r->end < cur->query_end) ? r->end : cur->query_end;

    if (out_addr)
    {
        *out_addr = ip;
    }

    if (ip < ov_end)
    {
        cur->cur_ip = ip + 1U;
    }
    else
    {
        cur->idx++;
        if (cur->idx < ranges->count && ranges->items[cur->idx].start <= cur->query_end)
        {
            cur->cur_ip = ranges->items[cur->idx].start;
        }
        else
        {
            cur->idx = ranges->count;
        }
    }

    return true;
}

bool maui_pool_next(maui_pool_t *pool, uint32_t *out_ip, uint16_t *out_port)
{
    if (!pool || !out_ip || !out_port)
    {
        return false;
    }

    if (!pool->compiled && !maui_pool_compile(pool))
    {
        return false;
    }

    if (pool->cursor >= pool->total_targets)
    {
        return false;
    }

    uint64_t cur      = pool->cursor++;
    uint64_t perm_idx = blackrock_permute(pool, cur);

    uint64_t ip_idx   = perm_idx / pool->ports.count;
    uint64_t port_idx = perm_idx % pool->ports.count;

    *out_ip   = resolve_ip(pool, ip_idx);
    *out_port = pool->ports.items[port_idx];

    LOG_TRACE(
        "Next target %" PRIu64 "/%" PRIu64 " -> " MAUI_IP_FMT ":%u",
        cur,
        pool->total_targets,
        MAUI_IP_ARG(*out_ip),
        (unsigned int)*out_port
    );
    return true;
}

void maui_pool_clear(maui_pool_t *pool)
{
    if (!pool)
    {
        return;
    }

    free(pool->excludes.items);
    free(pool->ranges.items);
    free(pool->ports.items);
    memset(pool, 0, sizeof(maui_pool_t));
}
/* pool.c */
bool maui_pool_next_asu8arr(maui_pool_t *pool, uint8_t out_ip[4], uint16_t *out_port)
{
    if (!out_ip)
    {
        return false;
    }

    uint32_t ip = 0;
    if (!maui_pool_next(pool, &ip, out_port))
    {
        return false;
    }

    out_ip[0] = (uint8_t)((ip >> 24) & 0xFFU);
    out_ip[1] = (uint8_t)((ip >> 16) & 0xFFU);
    out_ip[2] = (uint8_t)((ip >> 8)  & 0xFFU);
    out_ip[3] = (uint8_t)(ip & 0xFFU);
    return true;
}

bool maui_pool_exclude_reserved(maui_pool_t *pool)
{
    if (!pool || pool->compiled)
    {
        LOG_ERROR("Cannot exclude reserved ranges after pool has started scanning");
        return false;
    }

    static const struct
    {
        const char *cidr;
        const char *desc;
    } k_rfc_reserved_cidrs[] = {
        {"0.0.0.0/8", "RFC 1122: This host on this network"},
        {"10.0.0.0/8", "RFC 1918: Private-Use"},
        {"100.64.0.0/10", "RFC 6598: Shared Address Space (CGNAT)"},
        {"127.0.0.0/8", "RFC 1122: Loopback"},
        {"169.254.0.0/16", "RFC 3927: Link-Local (APIPA)"},
        {"172.16.0.0/12", "RFC 1918: Private-Use"},
        {"192.0.0.0/24", "RFC 6890: IETF Protocol Assignments"},
        {"192.0.2.0/24", "RFC 5737: Documentation (TEST-NET-1)"},
        {"192.88.99.0/24", "RFC 3068: 6to4 Relay Anycast (Deprecated)"},
        {"192.168.0.0/16", "RFC 1918: Private-Use"},
        {"198.18.0.0/15", "RFC 2544: Benchmarking"},
        {"198.51.100.0/24", "RFC 5737: Documentation (TEST-NET-2)"},
        {"203.0.113.0/24", "RFC 5737: Documentation (TEST-NET-3)"},
        {"224.0.0.0/4", "RFC 5771: Multicast (Class D)"},
        {"233.252.0.0/24", "RFC 6676: MCAST-TEST-NET"},
        {"240.0.0.0/4", "RFC 1112: Reserved for Future Use (Class E)"},
        {"255.255.255.255/32", "RFC 919: Limited Broadcast"}
    };

    const size_t count = sizeof(k_rfc_reserved_cidrs) / sizeof(k_rfc_reserved_cidrs[0]);
    LOG_DEBUG("Excluding %zu RFC special-purpose IPv4 ranges from pool", count);

    for (size_t i = 0; i < count; i++)
    {
        if (!maui_pool_exclude(pool, k_rfc_reserved_cidrs[i].cidr))
        {
            LOG_ERROR("Failed to exclude reserved RFC range '%s' [%s] (%zu/%zu)",
                      k_rfc_reserved_cidrs[i].cidr,
                      k_rfc_reserved_cidrs[i].desc,
                      i + 1, count);
            return false;
        }
        LOG_DEBUG("Excluded reserved RFC range '%s' [%s] (%zu/%zu)",
                  k_rfc_reserved_cidrs[i].cidr,
                  k_rfc_reserved_cidrs[i].desc,
                  i + 1, count);
    }

    LOG_DEBUG("Excluded %zu RFC special-purpose IPv4 ranges (%zu total exclusions queued)",
              count, pool->excludes.count);
    return true;
}
