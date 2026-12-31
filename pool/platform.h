#ifndef MAUI_POOL_PLATFORM_H
#define MAUI_POOL_PLATFORM_H

#include <stdint.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>

static inline uint64_t win32_rand(void)
{
    uint64_t val = 0;
    BCryptGenRandom(NULL, (PUCHAR)&val, sizeof(val), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return val;
}
#else
#include <stdio.h>

static inline uint64_t posix_rand(void)
{
    uint64_t val = 0;
    FILE *fp = fopen("/dev/urandom", "rb");
    if (fp)
    {
        size_t n = fread(&val, 1, sizeof(val), fp);
        fclose(fp);
        (void)n;
    }
    return val;
}
#endif

static inline uint64_t maui_pool_rand(void)
{
#ifdef _WIN32
    return win32_rand();
#else
    return posix_rand();
#endif
}

#endif
