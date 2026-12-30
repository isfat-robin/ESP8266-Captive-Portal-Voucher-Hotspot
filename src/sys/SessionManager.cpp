/*
 * ============================================================================
 * FAMHOTSPOT — SessionManager.cpp  (Phase 5)
 * ----------------------------------------------------------------------------
 * See SessionManager.h. Manual JSON (no ArduinoJson), atomic .tmp→rename
 * persistence, 64-bit monotonic microsecond deadlines + epoch persistence for
 * long TTLs (weeks/years) and unlimited sessions.
 * ============================================================================
 */

#include "pch.h"
#include <LittleFS.h>

#include "sys/SessionManager.h"
#include "auth/AuthState.h"
#include "core/MacUtil.h"
#include "core/TimeManager.h"
#include "net/ClientTracker.h"

#define SESSIONS_JSON_PATH  "/config/sessions.json"
#define SESSIONS_TMP_PATH   "/config/sessions.json.tmp"

// Sweep / sync cadences.
#define SESSION_SWEEP_MS     30000UL   // expiry check every 30 s
#define SESSION_SYNC_MS      300000UL  // storage mirror every 5 min

static uint32_t sessionClockEpoch()
{
    return TimeManager::instance().isValid() ? TimeManager::instance().epoch() : 0;
}

// Freeze a short-term session's remaining time while its device is offline.
// `expires_us` then stores the frozen remaining microseconds (not an absolute
// deadline). Returns false when no time is left (caller must expire the slot).
static bool freezeSession(SessionEntry &e)
{
    if (e.paused) {
        return true;
    }
    if (SessionManager::isUnlimited(e)) {
        return true;
    }
    const uint32_t rem = SessionManager::remainingSeconds(e);
    if (rem == 0 || rem == 0xFFFFFFFFu) {
        return false;
    }
    e.paused = 1;
    e.expires_us = (uint64_t)rem * 1000000ULL;
    e.expires_epoch = 0;
    return true;
}

// Resume a paused session: restart the monotonic deadline from the frozen
// remaining seconds and re-anchor the wall-clock expiry when the clock is set.
static uint32_t thawSession(SessionEntry &e)
{
    if (!e.paused) {
        return SessionManager::remainingSeconds(e);
    }
    const uint32_t rem = SessionManager::remainingSeconds(e);
    e.paused = 0;
    if (rem == 0 || rem == 0xFFFFFFFFu) {
        return rem;
    }
    e.expires_us = micros64() + (uint64_t)rem * 1000000ULL;
    const uint32_t now_epoch = sessionClockEpoch();
    if (now_epoch != 0 && now_epoch <= 0xFFFFFFFFu - rem) {
        e.expires_epoch = now_epoch + rem;
    } else {
        e.expires_epoch = 0;
    }
    return rem;
}

SessionManager::SessionManager()
    : m_last_sweep_ms(0)
    , m_last_sync_ms(0)
    , m_fs_ok(false)
    , m_clock_rebased(false)
{
    memset(m_table, 0, sizeof(m_table));
}

SessionManager &SessionManager::instance()
{
    static SessionManager s_instance;
    return s_instance;
}

// ---------------------------------------------------------------------------
// Read-only helpers
// ---------------------------------------------------------------------------

bool SessionManager::isUnlimited(const SessionEntry &e)
{
    return e.unlimited != 0 || e.expires_us == 0;
}

bool SessionManager::isExpired(const SessionEntry &e)
{
    if (isUnlimited(e)) {
        return false;
    }
    if (e.paused) {
        return e.expires_us == 0;
    }
    return micros64() >= e.expires_us;
}

uint32_t SessionManager::remainingSeconds(const SessionEntry &e)
{
    if (isUnlimited(e)) {
        return 0xFFFFFFFFu;
    }
    if (e.paused) {
        // Frozen remaining time (stored as microseconds in expires_us).
        if (e.expires_us == 0) {
            return 0;
        }
        uint64_t secs = (e.expires_us + 999999ULL) / 1000000ULL;
        if (secs >= 0xFFFFFFFEULL) {
            secs = 0xFFFFFFFEu;
        }
        return (uint32_t)secs;
    }
    const uint64_t now = micros64();
    if (now >= e.expires_us) {
        return 0;
    }
    uint64_t secs = (e.expires_us - now + 999999ULL) / 1000000ULL;
    if (secs >= 0xFFFFFFFEULL) {
        secs = 0xFFFFFFFEu;
    }
    return (uint32_t)secs;
}

uint32_t SessionManager::startedEpoch(const SessionEntry &e)
{
    if (e.started_epoch != 0) {
        return e.started_epoch;
    }
    const bool clock_ok = TimeManager::instance().isValid();
    if (!clock_ok) {
        return 0;
    }
    const uint64_t now_us = micros64();
    const uint64_t age_s =
        (now_us > e.started_us) ? (now_us - e.started_us) / 1000000ULL : 0;
    const uint32_t now_epoch = TimeManager::instance().epoch();
    return (now_epoch > age_s) ? (uint32_t)(now_epoch - age_s) : 0;
}

uint32_t SessionManager::expiresEpoch(const SessionEntry &e)
{
    if (isUnlimited(e) || e.paused) {
        return 0;
    }
    if (e.expires_epoch != 0) {
        return e.expires_epoch;
    }
    if (!TimeManager::instance().isValid()) {
        return 0;
    }
    const uint32_t rem = remainingSeconds(e);
    if (rem == 0 || rem == 0xFFFFFFFFu) {
        return 0;
    }
    const uint32_t now_epoch = TimeManager::instance().epoch();
    if (now_epoch > 0xFFFFFFFFu - rem) {
        return 0xFFFFFFFFu;
    }
    return now_epoch + rem;
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

void SessionManager::begin()
{
    m_fs_ok = LittleFS.begin();
    m_clock_rebased = false;
    loadFromFile();

    // Restore live sessions. AuthState is RAM only: MAC-bound sessions are
    // (re)armed by reconcile() once the device actually shows up on the
    // SoftAP, so a stale saved IP is never authenticated after a reboot (DHCP
    // may have leased it to a different device). Legacy IP-only sessions keep
    // the old IP-keyed restore behaviour.
    uint32_t restored = 0;
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        SessionEntry &e = m_table[i];
        if (!e.active) {
            continue;
        }
        if (isExpired(e)) {
            e.active = 0;
            e.ip = 0;
            continue;
        }
        if (!macIsZero(e.mac)) {
            e.ip = 0;   // re-attached to the current IP by reconcile()
            // A short-term (under 24 h) session restored after a reboot was
            // necessarily offline while powered down: freeze its saved
            // remaining time instead of charging the power-off gap.
            if (e.pausable && !e.paused && !freezeSession(e)) {
                e.active = 0;
                continue;
            }
            ++restored;
            continue;
        }
        if (e.ip == 0) {
            e.active = 0;
            continue;
        }
        const uint32_t rem = remainingSeconds(e);
        if (isUnlimited(e)) {
            AuthState::instance().authenticate(e.ip, 0);
        } else if (rem > 0 && rem != 0xFFFFFFFFu) {
            AuthState::instance().authenticate(e.ip, rem);
        } else {
            e.active = 0;
            e.ip = 0;
            continue;
        }
        ++restored;
    }

    if (TimeManager::instance().isValid()) {
        rebaseClock();
    }

    Serial.printf("[SESSION] %u session(s) queued/restored "
                  "(MAC-bound sessions attach on reconnect)\n",
                  (unsigned)restored);
}

// Once the wall clock becomes valid (NTP sync), re-derive every live
// session's monotonic deadline from its persisted absolute expires_epoch so a
// long power-off is accounted for accurately. Also fills in started_epoch.
// AuthState is re-armed only for sessions whose current IP is known (legacy
// IP-keyed sessions and online MAC-bound sessions); offline MAC-bound
// sessions are handled by reconcile() as soon as the device reconnects.
void SessionManager::rebaseClock()
{
    const bool clock_ok = TimeManager::instance().isValid();
    if (!clock_ok) {
        return;
    }
    const uint32_t now_epoch = TimeManager::instance().epoch();
    const uint64_t now_us = micros64();
    bool changed = false;

    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        SessionEntry &e = m_table[i];
        if (!e.active) {
            continue;
        }
        if (e.paused) {
            // Offline-paused short-term session: wall-clock time must not
            // consume its frozen remaining seconds. thawSession() re-anchors
            // the deadline on reconnect.
            continue;
        }
        if (isUnlimited(e)) {
            if (e.started_epoch == 0) {
                const uint64_t age_s =
                    (now_us > e.started_us)
                        ? (now_us - e.started_us) / 1000000ULL : 0;
                e.started_epoch =
                    (now_epoch > age_s) ? (uint32_t)(now_epoch - age_s) : 0;
                changed = true;
            }
            if (macIsZero(e.mac) && e.ip != 0) {
                AuthState::instance().authenticate(e.ip, 0);
            }
            continue;
        }

        uint32_t rem = remainingSeconds(e);
        if (rem == 0) {
            if (e.ip != 0 && !ipClaimedByOther(e.ip, &e)) {
                AuthState::instance().clear(e.ip);
            }
            e.active = 0;
            e.ip = 0;
            changed = true;
            continue;
        }
        if (e.expires_epoch != 0) {
            if (now_epoch >= e.expires_epoch) {
                if (e.ip != 0 && !ipClaimedByOther(e.ip, &e)) {
                    AuthState::instance().clear(e.ip);
                }
                e.active = 0;
                e.ip = 0;
                changed = true;
                continue;
            }
            rem = e.expires_epoch - now_epoch;
            e.expires_us = now_us + (uint64_t)rem * 1000000ULL;
            changed = true;
        } else {
            // Started while the clock was invalid: anchor it now.
            if (now_epoch <= 0xFFFFFFFFu - rem) {
                e.expires_epoch = now_epoch + rem;
                changed = true;
            }
        }
        if (e.started_epoch == 0) {
            const uint64_t age_s =
                (now_us > e.started_us)
                    ? (now_us - e.started_us) / 1000000ULL : 0;
            e.started_epoch =
                (now_epoch > age_s) ? (uint32_t)(now_epoch - age_s) : 0;
            changed = true;
        }
        if (e.ip != 0) {
            AuthState::instance().authenticate(e.ip, rem);
        }
    }

    m_clock_rebased = true;
    if (changed) {
        syncStorage();
    }
    Serial.println(F("[SESSION] clock synced — session deadlines rebased"));
}

void SessionManager::loop()
{
    const uint32_t now = millis();

    if (!m_clock_rebased && TimeManager::instance().isValid()) {
        rebaseClock();
    }

    if ((uint32_t)(now - m_last_sweep_ms) >= SESSION_SWEEP_MS) {
        m_last_sweep_ms = now;
        sweepExpired();
    }

    // Keep AuthState in sync with which device currently owns each IP.
    reconcile();

    if ((uint32_t)(now - m_last_sync_ms) >= SESSION_SYNC_MS) {
        m_last_sync_ms = now;
        syncStorage();
    }
}

// Is `ip` currently held by another active session slot (not `self`)?
bool SessionManager::ipClaimedByOther(uint32_t ip, const SessionEntry *self) const
{
    if (ip == 0) {
        return false;
    }
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        const SessionEntry &e = m_table[i];
        if (&e != self && e.active && e.ip == ip) {
            return true;
        }
    }
    return false;
}

void SessionManager::adopt(uint32_t ip, const uint8_t mac[6],
                           uint16_t package_id, uint32_t ttl_s,
                           bool pausable)
{
    const bool caller_has_mac = mac && !macIsZero(mac);
    // MAC is the durable identity: a returning device reuses its old slot
    // even if DHCP gave it a different IP. Fall back to an IP match for
    // legacy IP-keyed sessions.
    SessionEntry *e = caller_has_mac ? findByMacMutable(mac) : nullptr;
    if (!e) {
        SessionEntry *by_ip = findByIpMutable(ip);
        // Never hijack a slot bound to a different MAC.
        if (by_ip &&
            (!caller_has_mac || macIsZero(by_ip->mac) ||
             macEquals(by_ip->mac, mac))) {
            e = by_ip;
        }
    }
    if (!e) {
        e = findFreeSlot();
    }
    if (!e) {
        Serial.println(F("[SESSION] table full — session not tracked"));
        return;
    }
    // Detach AuthState from a previous IP this slot no longer owns.
    const uint32_t old_ip = e->ip;
    if (old_ip != 0 && old_ip != ip && !ipClaimedByOther(old_ip, e)) {
        AuthState::instance().clear(old_ip);
    }

    const uint64_t now_us = micros64();
    const uint32_t now_epoch = sessionClockEpoch();
    const bool unlimited = (ttl_s == 0);

    e->ip = ip;
    if (caller_has_mac) {
        memcpy(e->mac, mac, 6);
    } else {
        memset(e->mac, 0, 6);
    }
    e->started_us = now_us;
    e->expires_us = unlimited ? 0 : (now_us + (uint64_t)ttl_s * 1000000ULL);
    e->started_epoch = now_epoch;
    e->expires_epoch = 0;
    if (!unlimited && now_epoch != 0 &&
        now_epoch <= 0xFFFFFFFFu - ttl_s) {
        e->expires_epoch = now_epoch + ttl_s;
    }
    e->package_id = package_id;
    e->active = 1;
    e->unlimited = unlimited ? 1 : 0;
    e->paused = 0;
    e->pausable = (!unlimited && pausable) ? 1 : 0;

    // Keep AuthState in sync (idempotent if redeem() already did it).
    AuthState::instance().authenticate(ip, ttl_s);
    // Persist immediately so a reboot/OTA right after redeem does not lose
    // the session (previously only the 5-minute periodic sync wrote it).
    syncStorage();

    Serial.printf("[SESSION] adopted ip=%u pkg=%u ttl=%s%lu s mac=",
                  (unsigned)ip, (unsigned)package_id,
                  unlimited ? "unlimited/" : "", (unsigned long)ttl_s);
    if (caller_has_mac) {
        char mac_str[18];
        macToStr(mac, mac_str);
        Serial.println(mac_str);
    } else {
        Serial.println("(legacy ip-only)");
    }
}

void SessionManager::terminate(uint32_t ip)
{
    SessionEntry *e = findByIpMutable(ip);
    if (!e) {
        return;
    }
    e->active = 0;
    e->ip = 0;
    if (!ipClaimedByOther(ip, nullptr)) {
        AuthState::instance().clear(ip);
    }
    Serial.printf("[SESSION] terminated ip=%u\n", (unsigned)ip);
    syncStorage();
}

void SessionManager::terminateByMac(const uint8_t mac[6])
{
    if (macIsZero(mac)) {
        return;
    }
    SessionEntry *e = findByMacMutable(mac);
    if (!e) {
        return;
    }
    const uint32_t old_ip = e->ip;
    e->active = 0;
    e->ip = 0;
    if (old_ip != 0 && !ipClaimedByOther(old_ip, e)) {
        AuthState::instance().clear(old_ip);
    }
    char mac_str[18];
    macToStr(mac, mac_str);
    Serial.printf("[SESSION] terminated mac=%s (ip was %u)\n",
                  mac_str, (unsigned)old_ip);
    syncStorage();
}

void SessionManager::terminateClient(uint32_t ip, const uint8_t mac[6])
{
    bool any = false;
    if (mac && !macIsZero(mac)) {
        SessionEntry *e = findByMacMutable(mac);
        if (e) {
            const uint32_t old_ip = e->ip;
            e->active = 0;
            e->ip = 0;
            if (old_ip != 0 && !ipClaimedByOther(old_ip, e)) {
                AuthState::instance().clear(old_ip);
            }
            any = true;
        }
    }
    if (ip != 0) {
        // Legacy IP-keyed session (unbound MAC) or a stale IP-keyed orphan.
        SessionEntry *e = findByIpMutable(ip);
        if (e) {
            e->active = 0;
            e->ip = 0;
            any = true;
        }
        if (!ipClaimedByOther(ip, nullptr)) {
            AuthState::instance().clear(ip);
        }
    }
    if (any) {
        Serial.printf("[SESSION] terminated client ip=%u\n", (unsigned)ip);
        syncStorage();
    }
}

void SessionManager::clearAll()
{
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        if (m_table[i].active && m_table[i].ip != 0) {
            AuthState::instance().clear(m_table[i].ip);
        }
        memset(&m_table[i], 0, sizeof(SessionEntry));
    }
    syncStorage();
    Serial.println(F("[SESSION] all sessions cleared"));
}

void SessionManager::sweepExpired()
{
    uint32_t expired = 0;

    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        SessionEntry &e = m_table[i];
        if (!e.active) {
            continue;
        }
        if (isExpired(e)) {
            const uint32_t old_ip = e.ip;
            if (old_ip != 0 && !ipClaimedByOther(old_ip, &e)) {
                AuthState::instance().clear(old_ip);
            }
            e.active = 0;
            e.ip = 0;
            ++expired;
        }
    }

    if (expired > 0) {
        Serial.printf("[SESSION] expired %u session(s) — internet cut\n",
                      (unsigned)expired);
        syncStorage();
    }
}

uint32_t SessionManager::liveCount() const
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        const SessionEntry &e = m_table[i];
        if (!e.active) {
            continue;
        }
        if (isExpired(e)) {
            continue; // logically expired, awaiting sweep
        }
        ++n;
    }
    return n;
}

const SessionEntry *SessionManager::entryAt(uint32_t index) const
{
    if (index >= SESSION_MAX_CLIENTS) {
        return nullptr;
    }
    return &m_table[index];
}

const SessionEntry *SessionManager::findByMac(const uint8_t mac[6]) const
{
    if (macIsZero(mac)) {
        return nullptr;
    }
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        const SessionEntry &e = m_table[i];
        if (e.active && macEquals(e.mac, mac)) {
            return &e;
        }
    }
    return nullptr;
}

const SessionEntry *SessionManager::findByIp(uint32_t ip) const
{
    if (ip == 0) {
        return nullptr;
    }
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        const SessionEntry &e = m_table[i];
        if (e.active && e.ip == ip) {
            return &e;
        }
    }
    return nullptr;
}

bool SessionManager::isMacLive(const uint8_t mac[6]) const
{
    const SessionEntry *e = findByMac(mac);
    return e && !isExpired(*e);
}

uint32_t SessionManager::reconnectMac(const uint8_t mac[6], uint32_t new_ip)
{
    if (macIsZero(mac) || new_ip == 0) {
        return 0;
    }
    SessionEntry *e = findByMacMutable(mac);
    if (!e) {
        return 0;
    }
    if (isExpired(*e)) {
        const uint32_t old_ip = e->ip;
        if (old_ip != 0 && !ipClaimedByOther(old_ip, e)) {
            AuthState::instance().clear(old_ip);
        }
        e->active = 0;
        e->ip = 0;
        syncStorage();
        return 0;
    }

    bool changed = false;
    const uint32_t old_ip = e->ip;
    if (old_ip != new_ip) {
        if (old_ip != 0 && !ipClaimedByOther(old_ip, e)) {
            AuthState::instance().clear(old_ip);
        }
        e->ip = new_ip;
        changed = true;
    }
    const bool unlimited = isUnlimited(*e);
    uint32_t rem;
    if (e->paused) {
        // Device came back before reconcile() thawed the session: resume from
        // its frozen remaining time (no offline charge for short-term plans).
        rem = thawSession(*e);
        changed = true;
        if (rem == 0) {
            const uint32_t cur_ip = e->ip;
            e->active = 0;
            e->ip = 0;
            if (cur_ip != 0 && !ipClaimedByOther(cur_ip, e)) {
                AuthState::instance().clear(cur_ip);
            }
            syncStorage();
            return 0;
        }
    } else {
        rem = unlimited ? 0xFFFFFFFFu : remainingSeconds(*e);
    }
    AuthState::instance().authenticate(new_ip, unlimited ? 0 : rem);
    if (changed) {
        char mac_str[18];
        macToStr(mac, mac_str);
        Serial.printf("[SESSION] reconnect mac=%s ip %u -> %u remaining=%s%lu s\n",
                      mac_str, (unsigned)old_ip, (unsigned)new_ip,
                      unlimited ? "unlimited/" : "", (unsigned long)rem);
        syncStorage();
    }
    return rem;
}

void SessionManager::resume(uint32_t ip, const uint8_t mac[6],
                            uint16_t package_id, uint32_t remaining_s,
                            uint32_t started_epoch, uint32_t expires_epoch,
                            bool pausable)
{
    if (ip == 0 || remaining_s == 0) {
        return;
    }
    const bool caller_has_mac = mac && !macIsZero(mac);
    SessionEntry *e = caller_has_mac ? findByMacMutable(mac) : nullptr;
    if (!e) {
        SessionEntry *by_ip = findByIpMutable(ip);
        if (by_ip &&
            (!caller_has_mac || macIsZero(by_ip->mac) ||
             macEquals(by_ip->mac, mac))) {
            e = by_ip;
        }
    }
    if (!e) {
        e = findFreeSlot();
    }
    if (!e) {
        Serial.println(F("[SESSION] table full — cannot resume session"));
        return;
    }
    const uint32_t old_ip = e->ip;
    if (old_ip != 0 && old_ip != ip && !ipClaimedByOther(old_ip, e)) {
        AuthState::instance().clear(old_ip);
    }

    const uint64_t now_us = micros64();
    const uint32_t now_epoch = sessionClockEpoch();
    const bool unlimited = (remaining_s == 0xFFFFFFFFu);

    e->ip = ip;
    if (caller_has_mac) {
        memcpy(e->mac, mac, 6);
    } else {
        memset(e->mac, 0, 6);
    }
    e->expires_us = unlimited ? 0
                              : (now_us + (uint64_t)remaining_s * 1000000ULL);
    e->started_epoch = started_epoch;
    if (e->started_epoch == 0) {
        e->started_epoch = now_epoch;
    }
    e->expires_epoch = unlimited ? 0 : expires_epoch;
    if (!unlimited && e->expires_epoch == 0 && now_epoch != 0 &&
        now_epoch <= 0xFFFFFFFFu - remaining_s) {
        e->expires_epoch = now_epoch + remaining_s;
    }
    // Recover the original monotonic start from (expires - started) when both
    // epochs are known, so started_at/uptime reflect the first redemption.
    e->started_us = now_us;
    if (!unlimited && e->started_epoch != 0 &&
        e->expires_epoch > e->started_epoch) {
        const uint64_t elapsed_s =
            (uint64_t)(e->expires_epoch - e->started_epoch);
        const uint64_t rem_s = (uint64_t)remaining_s;
        if (elapsed_s > rem_s) {
            const uint64_t age_us = (elapsed_s - rem_s) * 1000000ULL;
            e->started_us = (now_us > age_us) ? (now_us - age_us) : 0;
        }
    }
    e->package_id = package_id;
    e->active = 1;
    e->unlimited = unlimited ? 1 : 0;
    e->paused = 0;
    e->pausable = (!unlimited && pausable) ? 1 : 0;

    AuthState::instance().authenticate(ip, unlimited ? 0 : remaining_s);
    syncStorage();

    Serial.printf("[SESSION] resumed ip=%u pkg=%u remaining=%s%lu s\n",
                  (unsigned)ip, (unsigned)package_id,
                  unlimited ? "unlimited/" : "", (unsigned long)remaining_s);
}

void SessionManager::reconcile()
{
    ClientTracker &ct = ClientTracker::instance();
    bool changed = false;

    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        SessionEntry &e = m_table[i];
        if (!e.active || macIsZero(e.mac)) {
            continue;   // legacy IP-keyed sessions keep their AuthState entry
        }

        if (isExpired(e)) {
            const uint32_t old_ip = e.ip;
            if (old_ip != 0 && !ipClaimedByOther(old_ip, &e)) {
                AuthState::instance().clear(old_ip);
            }
            e.active = 0;
            e.ip = 0;
            e.paused = 0;
            changed = true;
            continue;
        }

        uint32_t live_ip = 0;
        const bool online = ct.ipForMac(e.mac, live_ip) && live_ip != 0;

        if (online) {
            if (e.ip != live_ip) {
                const uint32_t old_ip = e.ip;
                if (old_ip != 0 && !ipClaimedByOther(old_ip, &e)) {
                    AuthState::instance().clear(old_ip);
                }
                e.ip = live_ip;
                changed = true;
                char mac_str[18];
                macToStr(e.mac, mac_str);
                Serial.printf("[SESSION] reconcile mac=%s ip %u -> %u\n",
                              mac_str, (unsigned)old_ip, (unsigned)live_ip);
            }
            if (e.paused) {
                // Device rejoined the SoftAP: restart the clock from the
                // frozen remaining time (offline time was not charged).
                const uint32_t rem = thawSession(e);
                changed = true;
                if (rem == 0) {
                    const uint32_t cur_ip = e.ip;
                    if (cur_ip != 0 && !ipClaimedByOther(cur_ip, &e)) {
                        AuthState::instance().clear(cur_ip);
                    }
                    e.active = 0;
                    e.ip = 0;
                    continue;
                }
                char mac_str[18];
                macToStr(e.mac, mac_str);
                Serial.printf("[SESSION] resumed online mac=%s remaining=%lu s\n",
                              mac_str, (unsigned long)rem);
            }
            // Re-arm AuthState for the remaining TTL if the entry was cleared
            // (e.g. after reboot, disconnect or low-heap AuthState eviction).
            if (!AuthState::instance().is_authenticated(live_ip)) {
                const bool unlimited = isUnlimited(e);
                const uint32_t rem = unlimited ? 0xFFFFFFFEu : remainingSeconds(e);
                if (rem > 0) {
                    AuthState::instance().authenticate(live_ip,
                                                       unlimited ? 0 : rem);
                }
            }
        } else if (e.ip != 0) {
            // Station is associated but its DHCP lease has not been polled yet
            // (e.g. right after reconnect): keep the binding and let the next
            // refresh() report the current IP. Detaching here would create an
            // unnecessary auth hole on every reconnect.
            if (ct.isAssociated(e.mac)) {
                continue;
            }
            // Device left the AP: cut its AuthState entry (the IP may be
            // leased to another client) but keep the session record.
            const uint32_t old_ip = e.ip;
            if (!ipClaimedByOther(old_ip, &e)) {
                AuthState::instance().clear(old_ip);
            }
            e.ip = 0;
            char mac_str[18];
            macToStr(e.mac, mac_str);
            if (e.pausable && !isUnlimited(e)) {
                // Short-term plan (under 24 h): freeze remaining time while
                // the device is offline; it resumes on reconnect.
                if (!freezeSession(e)) {
                    e.active = 0;
                    e.paused = 0;
                    changed = true;
                    Serial.printf("[SESSION] expired offline mac=%s\n", mac_str);
                    continue;
                }
                Serial.printf("[SESSION] paused offline mac=%s remaining=%lu s\n",
                              mac_str,
                              (unsigned long)remainingSeconds(e));
            }
            changed = true;
            Serial.printf("[SESSION] detached offline mac=%s (was ip %u)\n",
                          mac_str, (unsigned)old_ip);
        }
    }

    if (changed) {
        syncStorage();
    }
}

void SessionManager::flush()
{
    syncStorage();
}

SessionEntry *SessionManager::findFreeSlot()
{
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        if (!m_table[i].active) {
            return &m_table[i];
        }
    }
    return nullptr;
}

SessionEntry *SessionManager::findByIpMutable(uint32_t ip)
{
    if (ip == 0) {
        return nullptr;
    }
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        if (m_table[i].active && m_table[i].ip == ip) {
            return &m_table[i];
        }
    }
    return nullptr;
}

SessionEntry *SessionManager::findByMacMutable(const uint8_t mac[6])
{
    if (macIsZero(mac)) {
        return nullptr;
    }
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        if (m_table[i].active && macEquals(m_table[i].mac, mac)) {
            return &m_table[i];
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// Persistence — /config/sessions.json (streamed, atomic)
// ---------------------------------------------------------------------------

void SessionManager::syncStorage() const
{
    if (!m_fs_ok) {
        return;
    }

    File tmp = LittleFS.open(SESSIONS_TMP_PATH, "w");
    if (!tmp) {
        return;
    }

    const bool clock_ok = TimeManager::instance().isValid();
    const uint32_t now_epoch = clock_ok ? TimeManager::instance().epoch() : 0;

    // One session per line so loadFromFile() can parse line-by-line with a
    // small buffer (a single-line file would overflow the reader).
    tmp.printf("{\"schema_version\":1,\"sessions\":[\n");

    bool first = true;
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        const SessionEntry &e = m_table[i];
        if (!e.active) {
            continue;
        }
        // MAC-bound sessions persist even while the device is offline
        // (ip == 0) so its remaining time survives a reboot / WiFi drop.
        // Legacy sessions without an IP are meaningless: skip them.
        if (macIsZero(e.mac) && e.ip == 0) {
            continue;
        }
        char ip_str[16];
        ip_str[0] = '\0';
        if (e.ip != 0) {
            snprintf(ip_str, sizeof(ip_str), "%u.%u.%u.%u",
                     (unsigned)(e.ip & 0xFF), (unsigned)((e.ip >> 8) & 0xFF),
                     (unsigned)((e.ip >> 16) & 0xFF),
                     (unsigned)((e.ip >> 24) & 0xFF));
        }

        const bool unlimited = isUnlimited(e);
        uint32_t remaining = 0;
        if (!unlimited) {
            const uint32_t rem = remainingSeconds(e);
            remaining = (rem == 0xFFFFFFFFu) ? 0 : rem;
        }
        uint32_t started_ep = e.started_epoch;
        if (started_ep == 0 && clock_ok) {
            started_ep = startedEpoch(e);
        }
        // Paused sessions store their frozen remaining_seconds and no wall
        // clock deadline (the offline gap must not consume their time).
        uint32_t expires_ep = (unlimited || e.paused) ? 0 : e.expires_epoch;
        if (!unlimited && !e.paused && expires_ep == 0 && clock_ok &&
            remaining > 0 && now_epoch <= 0xFFFFFFFFu - remaining) {
            expires_ep = now_epoch + remaining;
        }
        tmp.printf("%s{\"ip\":\"%s\",\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\","
                   "\"package\":%u,\"remaining_seconds\":%lu,"
                   "\"unlimited\":%s,\"started_epoch\":%lu,"
                   "\"expires_epoch\":%lu,\"paused\":%s,\"pausable\":%s}",
                   first ? "" : ",", ip_str,
                   e.mac[0], e.mac[1], e.mac[2], e.mac[3], e.mac[4], e.mac[5],
                   (unsigned)e.package_id, (unsigned long)remaining,
                   unlimited ? "true" : "false",
                   (unsigned long)started_ep, (unsigned long)expires_ep,
                   e.paused ? "true" : "false",
                   e.pausable ? "true" : "false");
        tmp.print('\n');
        first = false;
    }
    tmp.printf("]}\n");
    tmp.close();

    if (LittleFS.exists(SESSIONS_JSON_PATH)) {
        LittleFS.remove(SESSIONS_JSON_PATH);
    }
    if (!LittleFS.rename(SESSIONS_TMP_PATH, SESSIONS_JSON_PATH)) {
        LittleFS.remove(SESSIONS_TMP_PATH);
    }
}

// Parse one "      {\"ip\":\"...\",...}" line into a SessionEntry.
static bool parseSessionLine(char *line, SessionEntry &out)
{
    memset(&out, 0, sizeof(out));

    auto extractStr = [&](const char *key, char *dst, size_t sz) -> bool {
        char *k = strstr(line, key);
        if (!k) return false;
        k = strchr(k + strlen(key), ':');
        if (!k) return false;
        char *q1 = strchr(k + 1, '"');
        if (!q1) return false;
        char *q2 = strchr(q1 + 1, '"');
        if (!q2) return false;
        size_t n = (size_t)(q2 - q1 - 1);
        if (n >= sz) n = sz - 1;
        memcpy(dst, q1 + 1, n);
        dst[n] = '\0';
        return true;
    };
    auto extractNum = [&](const char *key, uint32_t &dst) -> bool {
        char *k = strstr(line, key);
        if (!k) return false;
        k = strchr(k + strlen(key), ':');
        if (!k) return false;
        dst = (uint32_t)strtoul(k + 1, nullptr, 10);
        return true;
    };

    // IP (dotted decimal, little-endian byte order like (uint32_t)IPAddress).
    // Empty string = MAC-bound session whose device is currently offline.
    char ip_str[16];
    if (!extractStr("\"ip\"", ip_str, sizeof(ip_str))) {
        return false;
    }
    if (ip_str[0] != '\0') {
        unsigned a = 0, b = 0, c = 0, d = 0;
        if (sscanf(ip_str, "%u.%u.%u.%u", &a, &b, &c, &d) != 4 ||
            a > 255 || b > 255 || c > 255 || d > 255) {
            return false;
        }
        out.ip = a | (b << 8) | (c << 16) | (d << 24);
    }

    // MAC (colon-hex)
    char mac_str[18];
    if (extractStr("\"mac\"", mac_str, sizeof(mac_str))) {
        unsigned mm[6];
        if (sscanf(mac_str, "%02x:%02x:%02x:%02x:%02x:%02x",
                   &mm[0], &mm[1], &mm[2], &mm[3], &mm[4], &mm[5]) == 6) {
            for (int i = 0; i < 6; ++i) {
                out.mac[i] = (uint8_t)mm[i];
            }
        }
    }
    // A session needs at least one identity (IP or MAC).
    if (out.ip == 0 && macIsZero(out.mac)) {
        return false;
    }

    uint32_t num = 0;
    if (extractNum("\"package\"", num)) {
        out.package_id = (uint16_t)num;
    }

    const bool unlimited_flag = (strstr(line, "\"unlimited\":true") != nullptr);
    const bool paused_flag = (strstr(line, "\"paused\":true") != nullptr);
    const bool pausable_flag = (strstr(line, "\"pausable\":true") != nullptr);
    uint32_t rem = 0;
    const bool has_rem = extractNum("\"remaining_seconds\"", rem);
    uint32_t started_ep = 0, expires_ep = 0;
    extractNum("\"started_epoch\"", started_ep);   // optional (new format)
    extractNum("\"expires_epoch\"", expires_ep);   // optional (new format)

    const uint64_t now_us = micros64();
    out.pausable = pausable_flag ? 1 : 0;
    if (unlimited_flag || (!has_rem && expires_ep == 0)) {
        // Unlimited — explicit flag, or legacy file without a remaining key.
        out.unlimited = 1;
        out.paused = 0;
        out.expires_us = 0;
        out.expires_epoch = 0;
        out.started_epoch = started_ep;
    } else if (paused_flag && rem > 0) {
        // Offline-paused short-term session: expires_us stores the frozen
        // remaining time (microseconds), not a monotonic deadline.
        out.unlimited = 0;
        out.paused = 1;
        out.expires_us = (uint64_t)rem * 1000000ULL;
        out.expires_epoch = 0;
        out.started_epoch = started_ep;
    } else {
        out.unlimited = 0;
        out.paused = 0;
        // remaining_seconds == 0 with unlimited=false expires immediately.
        out.expires_us = now_us + (uint64_t)rem * 1000000ULL;
        out.expires_epoch = expires_ep;
        out.started_epoch = started_ep;
        if (out.started_epoch == 0 && expires_ep != 0 && expires_ep > rem) {
            out.started_epoch = expires_ep - rem;
        }
    }
    out.started_us = now_us;
    out.active = 1;
    return true;
}

bool SessionManager::loadFromFile()
{
    if (!m_fs_ok || !LittleFS.exists(SESSIONS_JSON_PATH)) {
        return false;
    }

    File f = LittleFS.open(SESSIONS_JSON_PATH, "r");
    if (!f) {
        return false;
    }

    // Heap line buffer on the stack? No — heap, loadFromFile runs once at boot
    // and the new format line is ~200 B.
    char *line = (char *)malloc(384);
    if (!line) {
        f.close();
        return false;
    }
    while (f.readBytesUntil('\n', line, 383) > 0) {
        line[383] = '\0';
        if (!strstr(line, "\"ip\"")) {
            continue;
        }
        SessionEntry *slot = findFreeSlot();
        if (!slot) {
            break;
        }
        SessionEntry e;
        if (!parseSessionLine(line, e)) {
            continue;
        }
        // Duplicate rows for the same MAC (crash mid-write safety): keep the
        // first one.
        if (!macIsZero(e.mac)) {
            bool dup = false;
            for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
                if (m_table[i].active && macEquals(m_table[i].mac, e.mac)) {
                    dup = true;
                    break;
                }
            }
            if (dup) {
                continue;
            }
        }
        *slot = e;
    }
    free(line);
    f.close();
    return true;
}
