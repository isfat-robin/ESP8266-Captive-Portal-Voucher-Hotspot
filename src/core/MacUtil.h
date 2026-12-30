/*
 * ============================================================================
 * FAMHOTSPOT — MacUtil.h  (small allocation-free MAC helpers)
 * ----------------------------------------------------------------------------
 * Shared formatting / parsing / comparison helpers for 6-byte station MACs.
 * Header-only inline functions so every module uses the same rules:
 *   • all-zero MAC means "unbound / unknown" (never a real station)
 *   • text form is uppercase "AA:BB:CC:DD:EE:FF" (18 bytes incl. NUL)
 *   • parser accepts upper/lower hex with ':' separators
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

static inline bool macIsZero(const uint8_t mac[6])
{
    return !mac ||
           (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0;
}

static inline bool macEquals(const uint8_t a[6], const uint8_t b[6])
{
    return a && b && memcmp(a, b, 6) == 0;
}

static inline void macToStr(const uint8_t mac[6], char out[18])
{
    if (!out) {
        return;
    }
    if (!mac) {
        out[0] = '\0';
        return;
    }
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static inline bool macFromStr(const char *s, uint8_t out[6])
{
    if (!s || !out) {
        return false;
    }
    while (*s == ' ' || *s == '\t') {
        ++s;
    }
    unsigned m0 = 0, m1 = 0, m2 = 0, m3 = 0, m4 = 0, m5 = 0;
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x",
               &m0, &m1, &m2, &m3, &m4, &m5) != 6) {
        return false;
    }
    out[0] = (uint8_t)m0;
    out[1] = (uint8_t)m1;
    out[2] = (uint8_t)m2;
    out[3] = (uint8_t)m3;
    out[4] = (uint8_t)m4;
    out[5] = (uint8_t)m5;
    return true;
}
