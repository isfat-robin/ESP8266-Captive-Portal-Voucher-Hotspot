/*
 * ============================================================================
 * FAMHOTSPOT — TimeManager  (NTP clock, architecture.md §2/§3)
 * ----------------------------------------------------------------------------
 * The ESP8266 has no RTC battery, so wall-clock time is reconstructed from
 * NTP (SNTP) once the STA uplink is up. Until the first sync succeeds the
 * clock is "invalid" and consumers (VoucherEngine timestamps) fall back to
 * the boot-epoch approximation — the same behaviour as before, but now the
 * estimate is corrected to real UTC after a sync, so voucher created/used
 * timestamps stay accurate across power cycles.
 *
 * Design (lean, no heap in the hot path):
 *   • configTime() with 3 pool servers + Asia/Dhaka display offset.
 *   • A single non-blocking poll in loop(): once per minute, if the clock is
 *     still invalid (or >12 h stale), attempt a re-sync.
 *   • time(nullptr) is the source of truth; isValid() gates consumers.
 *
 * NOTE: NTP needs a working upstream (STA) + UDP/123. On an AP-only boot
 * (no STA credentials) the clock simply stays invalid — no crash, no block.
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

class TimeManager
{
public:
    TimeManager();

    // Configure SNTP servers + timezone. Safe to call before STA is up.
    void begin();

    // Non-blocking: call from loop(). Re-syncs when the clock is invalid or
    // stale (>12 h). Returns the current Unix epoch (0 if never synced).
    uint32_t loop();

    // True once at least one NTP sync has succeeded (clock trustworthy).
    bool isValid() const;

    // Current Unix epoch seconds (UTC). 0 when never synced.
    uint32_t epoch() const;

    // Unix epoch of the last successful sync (0 = never). Used by
    // VoucherEngine to refine its boot-epoch estimate.
    uint32_t lastSyncEpoch() const { return m_last_sync_epoch; }

    static TimeManager &instance();

private:
    bool     m_valid;            // ever synced?
    uint32_t m_last_sync_epoch;  // epoch of last successful sync
    uint32_t m_last_try_ms;      // millis() of last sync attempt
    bool     m_started;          // begin() called?
    bool     m_sntp_started;     // configTime() actually invoked?
};