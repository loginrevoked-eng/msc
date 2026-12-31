#include "deser.h"
#include "log.h"
#include <stdlib.h>
#include <inttypes.h>

#define DUMP_HEADER_SIZE 36U
#define DUMP_RANGE_SIZE  8U
#define DUMP_PORT_SIZE   2U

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

static inline void write_u16_le(uint8_t *dst, uint16_t val)
{
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8) & 0xFFU);
}

static inline void write_u32_le(uint8_t *dst, uint32_t val)
{
    dst[0] = (uint8_t)(val & 0xFFU);
    dst[1] = (uint8_t)((val >> 8) & 0xFFU);
    dst[2] = (uint8_t)((val >> 16) & 0xFFU);
    dst[3] = (uint8_t)((val >> 24) & 0xFFU);
}

static inline void write_u64_le(uint8_t *dst, uint64_t val)
{
    write_u32_le(dst, (uint32_t)(val & 0xFFFFFFFFULL));
    write_u32_le(dst + 4, (uint32_t)((val >> 32) & 0xFFFFFFFFULL));
}

static inline uint16_t read_u16_le(const uint8_t *src)
{
    return (uint16_t)(((uint16_t)src[0]) | ((uint16_t)src[1] << 8));
}

static inline uint32_t read_u32_le(const uint8_t *src)
{
    return ((uint32_t)src[0])
         | ((uint32_t)src[1] << 8)
         | ((uint32_t)src[2] << 16)
         | ((uint32_t)src[3] << 24);
}

static inline uint64_t read_u64_le(const uint8_t *src)
{
    return ((uint64_t)read_u32_le(src))
         | ((uint64_t)read_u32_le(src + 4) << 32);
}

static uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++)
    {
        crc ^= (uint32_t)data[i];
        for (int bit = 0; bit < 8; bit++)
        {
            if (crc & 1U)
            {
                crc = (crc >> 1) ^ 0xEDB88320U;
            }
            else
            {
                crc >>= 1;
            }
        }
    }
    return crc;
}

static uint32_t compute_dump_crc32(const uint8_t *buf, size_t total_len)
{
    uint32_t crc = 0xFFFFFFFFU;
    crc = crc32_update(crc, buf, 4);
    crc = crc32_update(crc, buf + 8, total_len - 8);
    return ~crc;
}

uint32_t maui_pool_dump_size(const maui_pool_t *pool)
{
    if (!pool || !pool->compiled)
    {
        return 0;
    }

    uint64_t total = (uint64_t)DUMP_HEADER_SIZE
                   + ((uint64_t)pool->ranges.count * DUMP_RANGE_SIZE)
                   + ((uint64_t)pool->ports.count  * DUMP_PORT_SIZE);

    if (total > UINT32_MAX)
    {
        return 0;
    }

    return (uint32_t)total;
}

uint32_t maui_pool_dump(maui_pool_t *pool, uint8_t *out, uint32_t cap)
{
    if (!pool || !out)
    {
        return 0;
    }

    if (!pool->compiled && !maui_pool_compile(pool))
    {
        return 0;
    }

    uint32_t needed = maui_pool_dump_size(pool);
    if (needed == 0 || cap < needed)
    {
        LOG_ERROR("maui_pool_dump: buffer too small (%u bytes provided, %u required)", cap, needed);
        return 0;
    }

    out[0] = 'M';
    out[1] = 'A';
    out[2] = 'U';
    out[3] = 'I';

    out[8]  = 0x01U;
    out[9]  = 0x00U;
    out[10] = 0x00U;
    out[11] = 0x00U;

    write_u64_le(out + 12, pool->seed);
    write_u64_le(out + 20, pool->cursor);
    write_u32_le(out + 28, (uint32_t)pool->ranges.count);
    write_u32_le(out + 32, (uint32_t)pool->ports.count);

    uint8_t *ptr = out + DUMP_HEADER_SIZE;
    for (size_t i = 0; i < pool->ranges.count; i++)
    {
        write_u32_le(ptr, pool->ranges.items[i].start);
        write_u32_le(ptr + 4, pool->ranges.items[i].end);
        ptr += DUMP_RANGE_SIZE;
    }

    for (size_t i = 0; i < pool->ports.count; i++)
    {
        write_u16_le(ptr, pool->ports.items[i]);
        ptr += DUMP_PORT_SIZE;
    }

    uint32_t crc = compute_dump_crc32(out, needed);
    write_u32_le(out + 4, crc);

    return needed;
}

bool maui_pool_parse(maui_pool_t *pool, const uint8_t *buf, uint32_t len)
{
    if (!pool || !buf || len < DUMP_HEADER_SIZE)
    {
        LOG_ERROR("maui_pool_parse: invalid or truncated dump buffer");
        return false;
    }

    if (buf[0] != 'M' || buf[1] != 'A' || buf[2] != 'U' || buf[3] != 'I')
    {
        LOG_ERROR("maui_pool_parse: unrecognized dump magic header");
        return false;
    }

    if (buf[8] != 0x01U)
    {
        LOG_ERROR("maui_pool_parse: unsupported dump endianness marker: 0x%02x", buf[8]);
        return false;
    }

    uint64_t seed        = read_u64_le(buf + 12);
    uint64_t cursor      = read_u64_le(buf + 20);
    uint32_t range_count = read_u32_le(buf + 28);
    uint32_t port_count  = read_u32_le(buf + 32);

    uint64_t expected_len = (uint64_t)DUMP_HEADER_SIZE
                          + ((uint64_t)range_count * DUMP_RANGE_SIZE)
                          + ((uint64_t)port_count  * DUMP_PORT_SIZE);

    if (range_count == 0 || port_count == 0 || port_count > 65536U || (uint64_t)len != expected_len)
    {
        LOG_ERROR("maui_pool_parse: buffer length or counts invalid (got %u, expected %" PRIu64 ")", len, expected_len);
        return false;
    }

    uint32_t stored_crc   = read_u32_le(buf + 4);
    uint32_t computed_crc = compute_dump_crc32(buf, (size_t)expected_len);
    if (stored_crc != computed_crc)
    {
        LOG_ERROR("maui_pool_parse: CRC32 mismatch (stored 0x%08" PRIx32 ", computed 0x%08" PRIx32 ")", stored_crc, computed_crc);
        return false;
    }

    maui_ip_range_t *ranges = (maui_ip_range_t *)calloc(range_count, sizeof(maui_ip_range_t));
    if (!ranges)
    {
        LOG_ERROR("maui_pool_parse: out of memory restoring %u ranges", range_count);
        return false;
    }

    uint16_t *ports = (uint16_t *)malloc((size_t)port_count * sizeof(uint16_t));
    if (!ports)
    {
        free(ranges);
        LOG_ERROR("maui_pool_parse: out of memory restoring %u ports", port_count);
        return false;
    }

    const uint8_t *ptr   = buf + DUMP_HEADER_SIZE;
    uint64_t running_ips = 0;

    for (uint32_t i = 0; i < range_count; i++)
    {
        ranges[i].start      = read_u32_le(ptr);
        ranges[i].end        = read_u32_le(ptr + 4);
        ranges[i].prefix_idx = running_ips;
        ptr += DUMP_RANGE_SIZE;

        if (ranges[i].start > ranges[i].end)
        {
            free(ports);
            free(ranges);
            LOG_ERROR("maui_pool_parse: corrupted range bounds at index %u", i);
            return false;
        }

        running_ips += (uint64_t)(ranges[i].end - ranges[i].start) + 1ULL;
    }

    for (uint32_t i = 0; i < port_count; i++)
    {
        ports[i] = read_u16_le(ptr);
        ptr += DUMP_PORT_SIZE;

        if (i > 0 && ports[i] <= ports[i - 1])
        {
            free(ports);
            free(ranges);
            LOG_ERROR("maui_pool_parse: corrupted or unsorted port list at index %u", i);
            return false;
        }
    }

    uint64_t total_targets = running_ips * (uint64_t)port_count;
    if (cursor > total_targets)
    {
        free(ports);
        free(ranges);
        LOG_ERROR("maui_pool_parse: cursor %" PRIu64 " exceeds total targets %" PRIu64, cursor, total_targets);
        return false;
    }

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

    maui_pool_clear(pool);
    pool->raw_start     = ranges[0].start;
    pool->raw_end       = ranges[range_count - 1].end;
    pool->ranges.items  = ranges;
    pool->ranges.count  = range_count;
    pool->ranges.cap    = range_count;
    pool->ports.items   = ports;
    pool->ports.count   = port_count;
    pool->ports.cap     = port_count;
    pool->total_ips     = running_ips;
    pool->total_targets = total_targets;
    pool->seed          = seed;
    pool->cursor        = cursor;
    pool->blackrock_a   = a;
    pool->blackrock_b   = b;
    pool->compiled      = true;

    return true;
}
