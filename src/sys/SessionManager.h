/*
 * ============================================================================
 * FAMHOTSPOT — SessionManager  (Phase 5: session lifecycle management)
 * ----------------------------------------------------------------------------
 * Tracks active hotspot sessions and enforces expiry:
 *   • RAM session table (SESSION_MAX_CLIENTS = 16 entries, fixed size).
 *   • 30-second sweep loop: expires sessions whose TTL lapsed and clears the
 *     matching AuthState entry (so DNS redirects the client back to the
 *     portal immediately).
 *   • Storage sync: sessions are mirrored to /config/sessions.json every
 *     5 minutes (and on clean shutdown paths) so a reboot can restore live
 *     sessions instead of forcing re-authentication.
 *
 * Relationship to AuthState:
 *   AuthState is the DNS-path lookup (fast, no persistence, keyed by IP).
 *   SessionManager owns the authoritative session record (voucher code,
 *   package, MAC, expiry) and calls AuthState::authenticate()/clear() to keep
 *   the two in sync.
 *
 * MAC binding / reconnect:
 *   Sessions are keyed by the client's station MAC. AuthState is still keyed
 *   by IP (the DNS path only knows the source IP), so reconcile() maps every
 *   live MAC-bound session to the device's CURRENT IP via ClientTracker:
 *     • device offline / disconnected → its AuthState entry is cleared
 *       immediately (the IP may be leased to another client), but the session
 *       record and its remaining time stay alive;
 *     • device returns / DHCP leases a new IP → the session's IP is updated
 *       and AuthState is re-armed for the remaining TTL, with no re-charging.
 *   Legacy sessions with an all-zero MAC keep the old IP-keyed behaviour.
 *
 * Offline pause policy:
 *   • Short-term packages (TOTAL TTL under 24 h — minute/hour plans) PAUSE
 *     while the device is offline: its remaining seconds are frozen and resume
 *     when the device rejoins the SoftAP / gets a DHCP lease again. Paused
 *     state is persisted in sessions.json so an offline pause also survives a
 *     reboot.
 *   • Day-based packages (24 h or more) and unlimited plans do NOT pause:
 *     their wall-clock deadline keeps running while offline, and the session
 *     expires normally when its duration ends.
 *   • SessionManager::ttlIsPausable(ttl_s) is the single source of truth for
 *     this classification; callers pass the full package/voucher TTL to
 *     adopt()/resume() (not a reduced remaining time).
 *
 * Long-TTL design:
 *   • Expiry uses a 64-bit monotonic microsecond deadline (micros64()) —
 *     immune to millis() rollover and supports multi-week/year TTLs, plus
 *     0 = unlimited.
 *   • When NTP is valid the wall-clock epoch (started_epoch / expires_epoch)
 *     is also stored, and sessions.json persists both absolute epochs and
 *     remaining seconds. After a reboot the absolute epoch is used once the
 *     clock syncs (rebaseClock()), giving accurate restore for long TTLs.
 *   • sessions.json is written atomically (.tmp → rename).
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

// Maximum concurrent tracked sessions (RAM: 16 × ~40 B ≈ 640 B).
#ifndef SESSION_MAX_CLIENTS
#define SESSION_MAX_CLIENTS 16
#endif

// One tracked session (kept at 40 B; flags share one byte).
struct SessionEntry {
    uint64_t started_us;   // micros64() when adopted/restored
    uint64_t expires_us;   // micros64() deadline; 0 = unlimited
                           // (when paused: remaining time in microseconds)
    uint32_t ip;           // client IPv4, (uint32_t)IPAddress representation
    uint32_t started_epoch;// Unix epoch start (0 = unknown / no clock yet)
    uint32_t expires_epoch;// Unix epoch deadline (0 = unlimited/unknown/paused)
    uint8_t  mac[6];       // client MAC (audit trail)
    uint16_t package_id;   // package the session was granted by
    uint8_t  active : 1;   // 1 = live, 0 = expired/removed (slot free when 0)
    uint8_t  unlimited : 1;// 1 = never expires (TTL was 0)
    uint8_t  paused : 1;   // 1 = offline pause (hour/minute plans only)
    uint8_t  pausable : 1; // 1 = TTL was under 24 h -> pauses when offline
};

class SessionManager
{
public:
    SessionManager();

    // Start: load /config/sessions.json (if present) and re-arm AuthState
    // entries for sessions that have not expired.
    void begin();

    // Non-blocking 1 s tick: expiry sweep (every 30 s) + storage sync
    // (every 5 min) + one-shot clock rebase once NTP syncs. Call from loop().
    void loop();

    // Register a live session for `ip` (called right after voucher redeem).
    // `ttl_s` seconds from now; 0 = unlimited. `pausable` must be computed
    // from the FULL plan TTL via ttlIsPausable() (under 24 h plans pause while
    // offline; day plans do not). Reuses the slot bound to the same `mac` (if
    // any), else any existing slot for the same IP. A null or all-zero MAC
    // creates a legacy IP-keyed session.
    void adopt(uint32_t ip, const uint8_t mac[6], uint16_t package_id,
               uint32_t ttl_s, bool pausable);

    // True for short-term plans (under 24 h) whose session timer pauses while
    // the device is offline. Day-based (>= 24 h) and unlimited are false.
    static bool ttlIsPausable(uint32_t ttl_s) {
        return ttl_s > 0 && ttl_s < 86400UL;
    }

    // End a session immediately (logout / admin kick). Clears AuthState too.
    void terminate(uint32_t ip);
    // End the session bound to `mac` regardless of its current IP/online state.
    void terminateByMac(const uint8_t mac[6]);
    // Terminate by MAC when known, with an IP fallback (logout, admin kick).
    void terminateClient(uint32_t ip, const uint8_t mac[6]);

    // Expire everything (reboot-safety helper / admin "disconnect all").
    void clearAll();

    // Number of live sessions (active and not yet expired, online or offline).
    uint32_t liveCount() const;

    // Snapshot accessor for the admin API (NULL when out of range).
    const SessionEntry *entryAt(uint32_t index) const;

    // Lookup helpers (const, active records; callers check isExpired()).
    // findUsedByMac-style: returns the active record bound to `mac` even when
    // the device is temporarily offline (ip == 0).
    const SessionEntry *findByMac(const uint8_t mac[6]) const;
    const SessionEntry *findByIp(uint32_t ip) const;
    // True when a live (active, unexpired) session exists for `mac`.
    bool isMacLive(const uint8_t mac[6]) const;

    // Attach the MAC-bound session to `new_ip` (DHCP / reconnect) and re-arm
    // AuthState for its remaining TTL. Returns remaining seconds
    // (0xFFFFFFFF = unlimited) or 0 when there is no live session for `mac`.
    uint32_t reconnectMac(const uint8_t mac[6], uint32_t new_ip);

    // Resume (re-arm without re-charging) a voucher session for the same MAC
    // after it was ended/expired locally while voucher time remained. Keeps
    // the original start/expiry epochs when known (0 = clock unknown).
    // `pausable` comes from the voucher/package FULL TTL (ttlIsPausable).
    void resume(uint32_t ip, const uint8_t mac[6], uint16_t package_id,
                uint32_t remaining_s, uint32_t started_epoch,
                uint32_t expires_epoch, bool pausable);

    // Map every live MAC-bound session to the device's current AP IP (via
    // ClientTracker), clear AuthState for offline devices and re-arm it when
    // they return. Cheap; safe to call from loop() and request handlers.
    void reconcile();

    // Force an immediate storage sync (used before terminating the process).
    void flush();

    // --- Read-only helpers (used by AdminApi / WebPortal JSON) --------------
    // Remaining seconds: 0xFFFFFFFF = unlimited (same convention as AuthState),
    // 0 = expired.
    static uint32_t remainingSeconds(const SessionEntry &e);
    static uint32_t startedEpoch(const SessionEntry &e);
    static uint32_t expiresEpoch(const SessionEntry &e);
    static bool isExpired(const SessionEntry &e);
    static bool isUnlimited(const SessionEntry &e);

    static SessionManager &instance();

private:
    void sweepExpired();       // 30 s cadence
    void syncStorage() const;  // 5 min cadence
    void rebaseClock();        // one-shot when NTP first becomes valid
    bool loadFromFile();
    SessionEntry *findFreeSlot();
    SessionEntry *findByIpMutable(uint32_t ip);
    SessionEntry *findByMacMutable(const uint8_t mac[6]);
    bool ipClaimedByOther(uint32_t ip, const SessionEntry *self) const;

    SessionEntry m_table[SESSION_MAX_CLIENTS];
    uint32_t m_last_sweep_ms;
    uint32_t m_last_sync_ms;
    bool     m_fs_ok;
    bool     m_clock_rebased;
};
