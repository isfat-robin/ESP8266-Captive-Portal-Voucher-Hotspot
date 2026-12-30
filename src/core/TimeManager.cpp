/*
 * ============================================================================
 * FAMHOTSPOT — TimeManager.cpp
 * ----------------------------------------------------------------------------
 * See TimeManager.h. Lean SNTP wrapper around the core's configTime();
 * no heap, no blocking waits — a single once-per-minute poll in loop().
 * ============================================================================
 */

#include "pch.h"
#include <time.h>
#include <ESP8266WiFi.h>

#include "core/TimeManager.h"

// NTP server — single public anycast pool. Asia/Dhaka = UTC+6 (no DST).
// Only ONE server: the core's sntp_init() allocates per-server state, and
// every extra name costs heap this device cannot spare (free heap was down
// to ~4 KB with 3 servers; one keeps real-time without starving the web
// server). pool.ntp.org is an anycast pool — a single entry is enough.
static const char *NTP_SERVER_1 = "pool.ntp.org";
static const char *NTP_SERVER_2 = nullptr;
static const char *NTP_SERVER_3 = nullptr;

// Re-sync cadence: after a successful sync, refresh every 12 h (43200 s) to
// track drift. While the clock is still invalid, check every 2 s so the first
// SNTP reply (usually 1-3 s after configTime) is noticed immediately instead
// of leaving Started/Expires blank on the portal for up to a minute.
#define TIME_RECHECK_MS   60000UL
#define TIME_RECHECK_INVALID_MS 2000UL
#define TIME_RESYNC_S     43200UL

TimeManager::TimeManager()
    : m_valid(false)
    , m_last_sync_epoch(0)
    , m_last_try_ms(0)
    , m_started(false)
    , m_sntp_started(false)
{
}

TimeManager &TimeManager::instance()
{
    static TimeManager s_instance;
    return s_instance;
}

void TimeManager::begin()
{
    if (m_started) {
        return;
    }
    m_started = true;
    // configTime() is DEFERRED to loop(): the SNTP server state is
    // heap-allocated and this device runs with only ~4 KB free, so we only
    // pay for it once the STA uplink is actually connected. An AP-only box
    // (no upstream credentials) never needs the clock and never allocates.
    Serial.println(F("[TIME] NTP armed — syncs when the uplink is up"));
}

uint32_t TimeManager::loop()
{
    // Arm SNTP only once the STA link is up (see begin()).
    if (!m_sntp_started) {
        if (WiFi.status() == WL_CONNECTED) {
            configTime(6 * 3600L, 0, NTP_SERVER_1, NTP_SERVER_2, NTP_SERVER_3);
            m_sntp_started = true;
            Serial.println(F("[TIME] SNTP configured (pool.ntp.org, Asia/Dhaka)"));
        } else {
            return 0;   // uplink down — clock stays invalid, no allocation
        }
    }

    const uint32_t now = millis();
    const uint32_t interval = m_valid ? TIME_RECHECK_MS : TIME_RECHECK_INVALID_MS;

    // Throttle attempts: fast until the first valid time, then once a minute.
    if ((uint32_t)(now - m_last_try_ms) < interval) {
        return m_valid ? (uint32_t)time(nullptr) : 0;
    }
    m_last_try_ms = now;

    // Only (re)sync when the clock is invalid or stale. time() returns the
    // epoch; a value below ~1.7e9 (year 2024) means "not synced yet"
    // (the core seeds the clock at 1970 on boot).
    const time_t t = time(nullptr);
    const bool stale = !m_valid ||
                       (m_last_sync_epoch != 0 &&
                        (uint32_t)t - m_last_sync_epoch > TIME_RESYNC_S);
    if (t > 1700000000UL && !stale) {
        // Already synced and fresh — nothing to do.
        m_valid = true;
        return (uint32_t)t;
    }

    if (t > 1700000000UL) {
        // Clock is plausible again (re-sync window) — mark valid.
        m_valid = true;
        m_last_sync_epoch = (uint32_t)t;
        Serial.printf("[TIME] clock re-synced: epoch=%u\n",
                      (unsigned)m_last_sync_epoch);
        return (uint32_t)t;
    }

    // Still 1970-ish: the SNTP request is in flight (configTime is
    // non-blocking). Try again next minute.
    return 0;
}

bool TimeManager::isValid() const
{
    return m_valid && time(nullptr) > 1700000000UL;
}

uint32_t TimeManager::epoch() const
{
    const time_t t = time(nullptr);
    return (t > 1700000000UL) ? (uint32_t)t : 0;
}