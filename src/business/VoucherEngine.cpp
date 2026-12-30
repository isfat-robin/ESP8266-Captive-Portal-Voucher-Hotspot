/*
 * ============================================================================
 * FAMHOTSPOT — Wi-Fi Hotspot Gateway
 * ----------------------------------------------------------------------------
 * VoucherEngine.cpp — voucher store with full CRUD (Phase 4)
 * ----------------------------------------------------------------------------
 * See VoucherEngine.h. Manual JSON (no ArduinoJson): saves STREAM
 * entry-by-entry into the LittleFS file (no multi-KB static buffer), loads
 * stream line-by-line. Atomic .tmp->rename persistence. Tolerant loader
 * (bad entries skipped, rest of the store still loads).
 * ============================================================================
 */

#include "pch.h"
#include <LittleFS.h>
#include <ESP8266WiFi.h>

#include "business/VoucherEngine.h"
#include "business/PackageManager.h"
#include "auth/AuthState.h"
#include "core/MacUtil.h"
#include "core/TimeManager.h"
#include "net/ClientTracker.h"
#include "sys/SessionManager.h"

#define VOUCHERS_JSON_PATH   "/config/vouchers.json"
#define VOUCHERS_TMP_PATH    "/config/vouchers.json.tmp"
#define FREE_TRIALS_PATH     "/config/free_trials.json"
#define FREE_TRIALS_TMP_PATH "/config/free_trials.json.tmp"

// Stale-entry threshold for compact(): 24 hours.
#define VOUCHER_STALE_S      (24UL * 3600UL)

// Character pool for voucher codes: A-Z (26) + 0-9 (10) = 36 (base36).
static const char VOUCHER_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
static const uint8_t VOUCHER_ALPHABET_LEN = 36;

// ---------------------------------------------------------------------------
// Unix-time (no RTC battery on the ESP8266).
// Preferred source: TimeManager (NTP/SNTP) — once the STA uplink is up and a
// sync succeeds, epoch_now() returns REAL UTC, so voucher created/used
// timestamps stay accurate across power cycles. Until then (or on an AP-only
// boot with no upstream) it falls back to boot_epoch + elapsed millis, where
// boot_epoch defaults to 2026-01-01T00:00:00Z and is refined from the
// last-write timestamp of an existing config file. Timestamps are only used
// for ordering, compaction age and admin reporting — not for security.
// ---------------------------------------------------------------------------
#define BOOT_EPOCH_FALLBACK  1767225600UL   // 2026-01-01T00:00:00Z

static uint32_t s_boot_epoch = 0;
bool VoucherEngine::s_clock_deny = false;

static void ensure_boot_epoch()
{
    if (s_boot_epoch != 0) {
        return;
    }
    s_boot_epoch = BOOT_EPOCH_FALLBACK;
    File f = LittleFS.open("/config/network.json", "r");
    if (f) {
        time_t ts = f.getLastWrite();
        f.close();
        if (ts > 1700000000L) { // plausible Unix time (post Nov 2023)
            s_boot_epoch = (uint32_t)ts;
        }
    }
}

static uint32_t epoch_now()
{
    // 1) Real clock if NTP has synced (TimeManager::epoch() returns 0 until
    //    then — no branching on a possibly-unset time()).
    const uint32_t ntp = TimeManager::instance().epoch();
    if (ntp != 0) {
        return ntp;
    }
    // 2) Fallback: boot-epoch approximation.
    ensure_boot_epoch();
    return s_boot_epoch + (uint32_t)(millis() / 1000UL);
}

// ---------------------------------------------------------------------------
// IPv4 helpers — stored as the same uint32 representation as
// (uint32_t)IPAddress / AuthState keys, which on this core is the raw v4
// word in LITTLE-endian byte order (first octet in the low byte).
// ---------------------------------------------------------------------------

void VoucherEngine::ipToString(uint32_t ip, char *out, size_t out_sz)
{
    snprintf(out, out_sz, "%u.%u.%u.%u",
             (unsigned)(ip & 0xFF),
             (unsigned)((ip >> 8) & 0xFF),
             (unsigned)((ip >> 16) & 0xFF),
             (unsigned)((ip >> 24) & 0xFF));
}

uint32_t VoucherEngine::ipFromString(const char *s)
{
    if (!s || !*s) {
        return 0;
    }
    unsigned long a = 0, b = 0, c = 0, d = 0;
    int n = sscanf(s, "%lu.%lu.%lu.%lu", &a, &b, &c, &d);
    if (n != 4 || a > 255 || b > 255 || c > 255 || d > 255) {
        return 0;
    }
    // First octet goes in the low byte (matching (uint32_t)IPAddress).
    return (uint32_t)a | ((uint32_t)b << 8) |
           ((uint32_t)c << 16) | ((uint32_t)d << 24);
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

VoucherEngine::VoucherEngine()
    : m_count(0)
    , m_active_count(0)
    , m_next_id(1)
    , m_fs_ok(false)
    , m_loaded(false)
    , m_randomized(false)
    , m_pm(nullptr)
{
    memset(m_table, 0, sizeof(m_table));
}

VoucherEngine::~VoucherEngine()
{
}

VoucherEngine &VoucherEngine::instance()
{
    static VoucherEngine s_instance;
    return s_instance;
}

bool VoucherEngine::begin(uint8_t num_packages)
{
    m_fs_ok = LittleFS.begin();
    if (!m_fs_ok) {
        Serial.println(F("[VOUCHER] LittleFS unavailable — voucher store disabled"));
        return false;
    }
    ensure_boot_epoch();

    // main.cpp wires the package manager AFTER begin() (spec init order), so
    // fall back to the singleton for starter generation / TTL lookups.
    if (!m_pm) {
        m_pm = &PackageManager::instance();
    }

    // Seed the RNG once from MAC + chip ID (stable per device).
    if (!m_randomized) {
        const String mac = WiFi.macAddress();   // "AA:BB:CC:DD:EE:FF"
        const uint32_t seed =
            ((uint32_t)(uint8_t)mac[0]) |
            ((uint32_t)(uint8_t)mac[1] << 8) |
            ((uint32_t)ESP.getChipId() << 16);
        randomSeed(seed);
        m_randomized = true;
    }

    if (loadFromFile()) {
        m_loaded = true;
        Serial.printf("[VOUCHER] %lu vouchers loaded (%lu active)\n",
                      (unsigned long)m_count, (unsigned long)m_active_count);
        return true;
    }

    // First boot (or empty/corrupt file): pre-generate starter vouchers.
    if (num_packages == 0) {
        num_packages = PackageManager::DEFAULT_COUNT;
    }
    uint32_t generated = 0;
    char code[10];
    for (uint8_t pid = 1; pid <= num_packages; ++pid) {
        const PackageDef *pkg = m_pm->getById(pid);
        if (!pkg) {
            continue; // package unknown — skip (shouldn't happen)
        }
        uint32_t pkg_generated = 0;
        for (uint8_t k = 0; k < STARTER_PER_PACKAGE; ++k) {
            // persist=false: the batch is saved once, after the loop.
            if (generate(pid, code, false)) {
                ++pkg_generated;
                ++generated;
                // Print every starter code to Serial for admin documentation.
                Serial.printf("[VOUCHER] starter: %s (package %s)\n",
                              code, pkg->name);
            }
        }
        if (pkg_generated > 0) {
            Serial.printf("[VOUCHER] Initial generation: %u %s vouchers created\n",
                          (unsigned)pkg_generated, pkg->name);
        }
    }

    if (generated == 0) {
        Serial.println(F("[VOUCHER] WARNING: no starter vouchers generated"));
        return false;
    }

    if (!saveToFile()) {
        Serial.println(F("[VOUCHER] WARNING: starter batch persist failed"));
    }
    m_loaded = true;
    return true;
}

// ---------------------------------------------------------------------------
// CREATE
// ---------------------------------------------------------------------------

void VoucherEngine::makeCode(char out[10])
{
    for (int i = 0; i < 4; ++i) {
        out[i] = VOUCHER_ALPHABET[random(VOUCHER_ALPHABET_LEN)];
    }
    out[4] = '-';
    for (int i = 5; i < 9; ++i) {
        out[i] = VOUCHER_ALPHABET[random(VOUCHER_ALPHABET_LEN)];
    }
    out[9] = '\0';
}

void VoucherEngine::makeAdminCode(char out[10])
{
    // Admin-issued vouchers carry the fixed "ADMN-" prefix so they are easy to
    // recognise in the Clients/Vouchers lists; the 4 random base36 characters
    // after the dash keep them unique (36^4 combinations).
    memcpy(out, "ADMN-", 5);
    for (int i = 5; i < 9; ++i) {
        out[i] = VOUCHER_ALPHABET[random(VOUCHER_ALPHABET_LEN)];
    }
    out[9] = '\0';
}

void VoucherEngine::makePaymentCode(char out[10])
{
    // Payment-trial vouchers carry the fixed "PAYM-" prefix ("PAYM-XXXX",
    // same 9-char shape as normal codes so VoucherEntry stays 32 B and the
    // existing loader/tests keep working).
    memcpy(out, "PAYM-", 5);
    for (int i = 5; i < 9; ++i) {
        out[i] = VOUCHER_ALPHABET[random(VOUCHER_ALPHABET_LEN)];
    }
    out[9] = '\0';
}

bool VoucherEngine::codeExists(const char *code) const
{
    for (uint32_t i = 0; i < m_count; ++i) {
        if (strcmp(m_table[i].code, code) == 0) {
            return true;
        }
    }
    return false;
}

// Wrap-safe unique 16-bit id allocator. m_next_id is kept as uint32_t so the
// cursor can be normalised into 1..65535 without losing the next candidate;
// the table holds at most 150 entries, so a free id always exists unless the
// id space is exhausted (0 = failure).
uint16_t VoucherEngine::allocId()
{
    for (uint32_t attempt = 0; attempt < 0xFFFFUL; ++attempt) {
        uint32_t cand = m_next_id;
        if (cand == 0 || cand > 0xFFFFUL) {
            cand = 1;
        }
        m_next_id = (cand >= 0xFFFFUL) ? 1 : (cand + 1);
        bool taken = false;
        for (uint32_t i = 0; i < m_count; ++i) {
            if ((uint32_t)m_table[i].id == cand) {
                taken = true;
                break;
            }
        }
        if (!taken) {
            return (uint16_t)cand;
        }
    }
    return 0;
}

bool VoucherEngine::generateInto(uint8_t package_id, VoucherEntry &out,
                                 uint16_t custom_ttl_code, uint8_t valid_days)
{
    // Retry on (astronomically unlikely) collision — always unique.
    for (int attempt = 0; attempt < 32; ++attempt) {
        makeCode(out.code);
        if (!codeExists(out.code)) {
            out.id = allocId();
            if (out.id == 0) {
                return false;
            }
            out.active = true;
            out.created_at = epoch_now();
            out.package_id = package_id;
            out.used = false;
            memset(out.used_by_mac, 0, sizeof(out.used_by_mac));
            out.used_at = 0;
            out.valid_days = valid_days;
            out.custom_ttl_min = custom_ttl_code;
            return true;
        }
    }
    return false; // table saturated with near-identical codes — give up
}

uint16_t VoucherEngine::encodeCustomTtl(uint32_t value, bool days,
                                        bool unlimited)
{
    if (unlimited) {
        return CUSTOM_TTL_UNLIMITED;
    }
    if (value == 0) {
        return 0;   // inherit package TTL
    }
    if (days) {
        if (value > CUSTOM_TTL_MAX_DAYS) value = CUSTOM_TTL_MAX_DAYS;
        return (uint16_t)(CUSTOM_TTL_DAY_FLAG | (uint16_t)value);
    }
    if (value > CUSTOM_TTL_MAX_MINUTES) value = CUSTOM_TTL_MAX_MINUTES;
    return (uint16_t)value;
}

bool VoucherEngine::generate(uint8_t package_id, char out_code[10],
                             bool persist, uint16_t custom_ttl_code,
                             uint8_t valid_days)
{
    if (m_count >= MAX_VOUCHERS) {
        return false; // store full
    }
    if (m_pm && !m_pm->getById(package_id)) {
        return false; // unknown package
    }
    // Normalise the encoded override (clamp days/minutes, keep 0xFFFF as-is).
    if (custom_ttl_code == CUSTOM_TTL_UNLIMITED) {
        // unlimited — already canonical
    } else if (custom_ttl_code & CUSTOM_TTL_DAY_FLAG) {
        uint32_t v = custom_ttl_code & 0x7FFFu;
        custom_ttl_code = encodeCustomTtl(v, true, false);
    } else if (custom_ttl_code == 0) {
        // inherit package TTL
    } else {
        custom_ttl_code = encodeCustomTtl(custom_ttl_code, false, false);
    }

    VoucherEntry entry;
    memset(&entry, 0, sizeof(entry));
    if (!generateInto(package_id, entry, custom_ttl_code, valid_days)) {
        return false;
    }

    m_table[m_count] = entry;
    ++m_count;
    ++m_active_count;

    if (out_code) {
        memcpy(out_code, entry.code, 10);
    }

    // Auto-save on every generate (atomic .tmp -> rename) unless deferred.
    if (persist && !saveToFile()) {
        Serial.println(F("[VOUCHER] WARNING: generate — persist failed"));
    }
    return true;
}

bool VoucherEngine::generateAdmin(uint8_t package_id,
                                  const uint8_t client_mac[6],
                                  char out_code[10])
{
    if (m_count >= MAX_VOUCHERS) {
        return false; // store full
    }
    if (m_pm && !m_pm->getById(package_id)) {
        return false; // unknown package
    }

    VoucherEntry entry;
    memset(&entry, 0, sizeof(entry));
    bool unique = false;
    for (int attempt = 0; attempt < 32; ++attempt) {
        makeAdminCode(entry.code);
        if (!codeExists(entry.code)) {
            unique = true;
            break;
        }
    }
    if (!unique) {
        return false;
    }

    const uint32_t now = epoch_now();
    entry.id = allocId();
    if (entry.id == 0) {
        return false;
    }
    entry.active = true;
    entry.created_at = now;
    entry.package_id = package_id;
    entry.used = true;            // already assigned to the client
    if (client_mac && !macIsZero(client_mac)) {
        memcpy(entry.used_by_mac, client_mac, 6);
    } else {
        memset(entry.used_by_mac, 0, 6);
    }
    entry.used_at = now;
    entry.valid_days = 0;
    entry.custom_ttl_min = 0;     // inherit the package TTL

    m_table[m_count] = entry;
    ++m_count;
    // Not counted in m_active_count: activeCount() means "active && !used".

    if (out_code) {
        memcpy(out_code, entry.code, 10);
    }
    if (!saveToFile()) {
        Serial.println(F("[VOUCHER] WARNING: generateAdmin — persist failed"));
    }
    return true;
}

// ---------------------------------------------------------------------------
// Free payment-trial vouchers (PAYM-XXXX) + persistent per-device daily ledger
// ---------------------------------------------------------------------------

// Asia/Dhaka calendar day number (UTC+6, no DST): local midnight falls at
// 18:00 UTC, matching TimeManager's configTime(6 * 3600, 0, ...). A claim at
// 23:05 Dhaka belongs to that day; after local midnight the day number moves
// on, so the same device becomes eligible again (the portal handler still
// refuses devices with an active package/session, so the reset only becomes
// usable once that package has ended).
static uint32_t dhakaDayNumber(uint32_t epoch)
{
    return (epoch + 6UL * 3600UL) / 86400UL;
}

// Returns the stored Dhaka day number for `mac`, -1 when absent, or -2 when
// only a legacy MAC-only line exists (written by the first free-trial build
// before the daily rule — the RAM table check in hasUsedFreeTrial() covers a
// same-day claim from that build).
int32_t VoucherEngine::trialLedgerDayFor(const uint8_t mac[6]) const
{
    if (!LittleFS.exists(FREE_TRIALS_PATH)) {
        return -1;
    }
    File f = LittleFS.open(FREE_TRIALS_PATH, "r");
    if (!f) {
        // The file exists but could not be opened: fail closed so a device
        // cannot bypass the daily rule when the filesystem/heap is unhappy.
        return -3;
    }
    // Byte-wise f.read() (NOT readBytesUntil/timedRead: Stream::timedRead
    // calls yield() at EOF, which panics when called from a SYS-context HTTP
    // handler). read() returns -1 at EOF immediately without yielding.
    char line[40];
    size_t n = 0;
    bool overflow = false;
    int32_t found = -1;
    bool legacy = false;
    while (true) {
        const int c = f.read();
        if (c < 0 || c == '\n') {
            if (n > 0 && !overflow) {
                while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == ' ' ||
                                 line[n - 1] == '\t')) {
                    --n;
                }
                line[n] = '\0';
                size_t i = 0;
                while (i < n && line[i] != ' ' && line[i] != '\t') ++i;
                char macbuf[18];
                if (i > 0 && i < sizeof(macbuf)) {
                    memcpy(macbuf, line, i);
                    macbuf[i] = '\0';
                    uint8_t parsed[6];
                    if (macFromStr(macbuf, parsed) && macEquals(parsed, mac)) {
                        size_t j = i;
                        while (j < n && (line[j] == ' ' || line[j] == '\t')) ++j;
                        if (j >= n) {
                            legacy = true;
                        } else if (line[j] >= '0' && line[j] <= '9') {
                            uint32_t day = 0;
                            bool ok = true;
                            for (; j < n; ++j) {
                                if (line[j] < '0' || line[j] > '9') {
                                    ok = false;
                                    break;
                                }
                                day = day * 10UL + (uint32_t)(line[j] - '0');
                            }
                            if (ok) {
                                found = (int32_t)day;
                            }
                        }
                    }
                }
            }
            n = 0;
            overflow = false;
            if (c < 0) {
                break;
            }
        } else if (n < sizeof(line) - 1) {
            line[n++] = (char)c;
        } else {
            overflow = true;   // overlong line — ignore it
        }
    }
    f.close();
    if (found >= 0) {
        return found;
    }
    return legacy ? -2 : -1;
}

// Atomic rewrite: copy every other device's line to <file>.tmp (dropping any
// previous line for this MAC, legacy or dated), append "MAC day", then rename
// over the real ledger. Small stack buffers and byte-wise reads -> no heap
// and no yield (safe from HTTP handlers).
bool VoucherEngine::trialLedgerAdd(const uint8_t mac[6], uint32_t day) const
{
    char mac_str[18];
    macToStr(mac, mac_str);

    File tmp = LittleFS.open(FREE_TRIALS_TMP_PATH, "w");
    if (!tmp) {
        Serial.println(F("[VOUCHER] free-trial ledger: tmp open failed"));
        return false;
    }
    bool ok = true;
    if (LittleFS.exists(FREE_TRIALS_PATH)) {
        File src = LittleFS.open(FREE_TRIALS_PATH, "r");
        if (src) {
            char line[48];
            size_t n = 0;
            bool overflow = false;
            while (ok) {
                const int c = src.read();
                if (c >= 0 && c != '\n') {
                    if (n < sizeof(line) - 1) {
                        line[n++] = (char)c;
                    } else {
                        overflow = true;
                    }
                    continue;
                }
                if (n > 0 && !overflow) {
                    while (n > 0 && (line[n - 1] == '\r' ||
                                     line[n - 1] == ' ' ||
                                     line[n - 1] == '\t')) {
                        --n;
                    }
                    line[n] = '\0';
                    size_t i = 0;
                    while (i < n && line[i] != ' ' && line[i] != '\t') ++i;
                    bool same = false;
                    char macbuf[18];
                    if (i > 0 && i < sizeof(macbuf)) {
                        memcpy(macbuf, line, i);
                        macbuf[i] = '\0';
                        uint8_t parsed[6];
                        same = macFromStr(macbuf, parsed) &&
                               macEquals(parsed, mac);
                    }
                    if (!same) {
                        if (tmp.write((const uint8_t *)line, n) != n ||
                            tmp.write((const uint8_t *)"\n", 1) != 1) {
                            ok = false;
                        }
                    }
                }
                n = 0;
                overflow = false;
                if (c < 0) {
                    break;
                }
            }
            src.close();
        }
    }
    if (ok) {
        char rec[40];
        const int len = snprintf(rec, sizeof(rec), "%s %lu\n", mac_str,
                                 (unsigned long)day);
        if (len <= 0 || (size_t)len >= sizeof(rec) ||
            tmp.write((const uint8_t *)rec, (size_t)len) != (size_t)len) {
            ok = false;
        }
    }
    tmp.close();

    if (!ok) {
        LittleFS.remove(FREE_TRIALS_TMP_PATH);
        return false;
    }
    if (LittleFS.exists(FREE_TRIALS_PATH)) {
        LittleFS.remove(FREE_TRIALS_PATH);
    }
    if (!LittleFS.rename(FREE_TRIALS_TMP_PATH, FREE_TRIALS_PATH)) {
        Serial.println(F("[VOUCHER] free-trial ledger: rename failed"));
        LittleFS.remove(FREE_TRIALS_TMP_PATH);
        return false;
    }
    return true;
}

bool VoucherEngine::hasUsedFreeTrial(const uint8_t mac[6]) const
{
    if (!mac || macIsZero(mac)) {
        return true;   // device identity required: fail closed
    }
    const uint32_t today = dhakaDayNumber(epoch_now());
    // 1) Any PAYM- voucher currently in the RAM table bound to this device
    //    and claimed TODAY (Dhaka calendar day). Older PAYM- vouchers from
    //    previous days never block the new day's trial.
    for (uint32_t i = 0; i < m_count; ++i) {
        const VoucherEntry &e = m_table[i];
        if (e.used && isPaymentTrialCode(e.code) &&
            !macIsZero(e.used_by_mac) && macEquals(e.used_by_mac, mac) &&
            e.used_at != 0 && dhakaDayNumber(e.used_at) == today) {
            return true;
        }
    }
    // 2) Persistent per-device day ledger — survives voucher compaction,
    //    reboots and the hourly cleanup, so the one-per-day rule cannot be
    //    bypassed. A legacy MAC-only line (old format) falls back to step 1
    //    for today's claim and otherwise counts as a past day.
    const int32_t day = trialLedgerDayFor(mac);
    if (day == -3) {
        return true;   // ledger exists but unreadable: fail closed
    }
    return day >= 0 && (uint32_t)day == today;
}

bool VoucherEngine::generatePaymentTrial(uint8_t package_id,
                                         const uint8_t client_mac[6],
                                         uint16_t minutes,
                                         char out_code[10])
{
    if (m_count >= MAX_VOUCHERS) {
        return false; // store full
    }
    if (!client_mac || macIsZero(client_mac)) {
        return false; // cannot bind the trial to a device
    }
    if (m_pm && !m_pm->getById(package_id)) {
        return false; // unknown package
    }
    if (minutes == 0 || minutes > CUSTOM_TTL_MAX_MINUTES) {
        return false;
    }
    if (hasUsedFreeTrial(client_mac)) {
        return false; // already claimed today's free trial (Dhaka date)
    }

    VoucherEntry entry;
    memset(&entry, 0, sizeof(entry));
    bool unique = false;
    for (int attempt = 0; attempt < 32; ++attempt) {
        makePaymentCode(entry.code);
        if (!codeExists(entry.code)) {
            unique = true;
            break;
        }
    }
    if (!unique) {
        return false;
    }

    const uint32_t now = epoch_now();
    entry.id = allocId();
    if (entry.id == 0) {
        return false;
    }
    entry.active = true;
    entry.created_at = now;
    entry.package_id = package_id;
    entry.used = true;            // granted immediately to this device
    memcpy(entry.used_by_mac, client_mac, 6);
    entry.used_at = now;
    entry.valid_days = 0;
    entry.custom_ttl_min = encodeCustomTtl(minutes, false, false);

    m_table[m_count] = entry;
    ++m_count;
    // Not counted in m_active_count: activeCount() means "active && !used".

    if (out_code) {
        memcpy(out_code, entry.code, 10);
    }
    // Record the device + Dhaka calendar day in the persistent ledger BEFORE
    // persisting vouchers so a reboot right after issuing the trial cannot
    // hand out another one on the same day.
    const uint32_t trial_day = dhakaDayNumber(now);
    if (!trialLedgerAdd(client_mac, trial_day)) {
        Serial.println(F("[VOUCHER] WARNING: free-trial ledger persist failed"));
    }
    if (!saveToFile()) {
        Serial.println(F("[VOUCHER] WARNING: generatePaymentTrial — persist failed"));
    }
    char mac_str[18];
    macToStr(client_mac, mac_str);
    Serial.printf_P(PSTR("[VOUCHER] PAYM trial %s issued (mac=%s, %u min, "
                         "day=%lu)\n"),
                    entry.code, mac_str, (unsigned)minutes,
                    (unsigned long)trial_day);
    return true;
}

uint32_t VoucherEngine::expireFreeTrials()
{
    SessionManager &sm = SessionManager::instance();
    const bool clock_ok = clockValid();
    uint32_t expired = 0;
    for (uint32_t i = 0; i < m_count; ++i) {
        VoucherEntry &e = m_table[i];
        if (!e.used || !e.active || !isPaymentTrialCode(e.code)) {
            continue;
        }
        if (macIsZero(e.used_by_mac)) {
            continue;
        }
        // While the device's session is still live (its monotonic deadline
        // has not passed) the trial is active — never cut it early because
        // of an NTP clock step.
        if (sm.isMacLive(e.used_by_mac)) {
            continue;
        }
        // Session is gone: suspend once the voucher's own TTL has elapsed,
        // or immediately when the wall clock is unavailable (the monotonic
        // session record was the authority and it has ended).
        const uint32_t rem = remainingSecondsForVoucher(e);
        if (rem == 0 || !clock_ok) {
            e.active = false;   // used stays true -> shows as suspended
            ++expired;
            char mac_str[18];
            macToStr(e.used_by_mac, mac_str);
            Serial.printf_P(PSTR("[VOUCHER] PAYM trial %s expired — "
                                 "auto-suspended (mac=%s)\n"),
                            e.code, mac_str);
        }
    }
    if (expired > 0) {
        if (!saveToFile()) {
            Serial.println(F("[VOUCHER] WARNING: free-trial expiry — persist failed"));
        }
    }
    return expired;
}

// ---------------------------------------------------------------------------
// READ / REDEEM
// ---------------------------------------------------------------------------

VoucherEngine::RedeemResult VoucherEngine::checkValidity(
    const VoucherEntry &v) const
{
    // Voucher validity window (if set). Needs a trustworthy clock: when NTP
    // has never synced, GRACE_DENY rejects instead of guessing; GRACE_ALLOW
    // ignores the validity window but the session TTL is still enforced with
    // millis()-based timers, so no extra internet access is granted.
    if (v.valid_days == 0) {
        return REDEEM_OK;
    }
    if (!clockValid()) {
        return s_clock_deny ? CODE_CLOCK_INVALID : REDEEM_OK;
    }
    const uint32_t exp = expiresAtEpoch(v);
    if (exp != 0 && epoch_now() >= exp) {
        return CODE_EXPIRED;
    }
    return REDEEM_OK;
}

uint32_t VoucherEngine::remainingSecondsForVoucher(const VoucherEntry &v) const
{
    const uint32_t ttl_s = ttlSecondsFor(v);
    if (ttl_s == 0) {
        return 0xFFFFFFFFu;   // unlimited
    }
    if (v.used_at == 0) {
        return 0;
    }
    // A live MAC-bound SessionEntry is the authoritative clock for short-term
    // (pausable, under 24 h) plans: while the device is offline its remaining
    // time is frozen in the session record and must not be consumed by the
    // wall clock. Day plans (>= 24 h) are not pausable and keep using the
    // wall-clock deadline below.
    if (v.used && !macIsZero(v.used_by_mac)) {
        const SessionEntry *s =
            SessionManager::instance().findByMac(v.used_by_mac);
        if (s && s->active) {
            if (SessionManager::isExpired(*s)) {
                return 0;
            }
            if (s->pausable || s->paused) {
                return SessionManager::remainingSeconds(*s);
            }
        }
    }
    const uint64_t end = (uint64_t)v.used_at + (uint64_t)ttl_s;
    const uint64_t now = (uint64_t)epoch_now();
    if (now >= end) {
        return 0;
    }
    const uint64_t rem = end - now;
    return (rem >= 0xFFFFFFFEULL) ? 0xFFFFFFFEu : (uint32_t)rem;
}

VoucherEngine::RedeemResult VoucherEngine::redeem(const char *code,
                                                  uint32_t client_ip,
                                                  const uint8_t mac[6])
{
    if (!code || !code[0]) {
        return CODE_NOT_FOUND;
    }

    VoucherEntry *v = nullptr;
    for (uint32_t i = 0; i < m_count; ++i) {
        if (strcmp(m_table[i].code, code) == 0) {
            v = &m_table[i];
            break;
        }
    }
    if (!v) {
        return CODE_NOT_FOUND;
    }

    const bool caller_has_mac = mac && !macIsZero(mac);
    const bool bound = !macIsZero(v->used_by_mac);

    if (v->used) {
        if (bound) {
            // A voucher belongs to the device that first redeemed it. Another
            // MAC gets the generic "already used" answer (no device info leak).
            if (!caller_has_mac || !macEquals(v->used_by_mac, mac)) {
                return CODE_ALREADY_USED;
            }
            if (!v->active) {
                return CODE_REVOKED;   // same device re-entered a suspended voucher
            }
            // Same MAC, still active: caller decides already-active vs reconnect.
            return CODE_ALREADY_USED_SAME_MAC;
        }
        // Legacy unbound entry (loaded from old vouchers.json / LAN-side
        // redeem): only an already-authenticated IP is an idempotent retry;
        // it can never be claimed by a newly seen MAC.
        if (!caller_has_mac && AuthState::instance().is_authenticated(client_ip)) {
            return CODE_ALREADY_USED_SAME_MAC;
        }
        return CODE_ALREADY_USED;
    }
    if (!v->active) {
        return CODE_REVOKED; // suspended/revoked by the administrator
    }

    const RedeemResult window = checkValidity(*v);
    if (window != REDEEM_OK) {
        return window;
    }

    // Resolve the effective session TTL: per-voucher override, else package
    // TTL. 0 means UNLIMITED (custom unlimited or package ttl_minutes == 0)
    // and is passed through to AuthState/SessionManager as-is; only a missing
    // package falls back to AUTH_DEFAULT_TTL_S inside ttlSecondsFor().
    const uint32_t ttl_s = ttlSecondsFor(*v);

    // Mark used + bind this device + record audit trail.
    v->used = true;
    v->used_at = epoch_now();
    if (caller_has_mac) {
        memcpy(v->used_by_mac, mac, 6);
    } else {
        memset(v->used_by_mac, 0, 6);
    }
    --m_active_count;

    // Authenticate the client for the effective TTL. WebPortal::handleAuth
    // follows up with SessionManager::adopt(), which re-arms AuthState with
    // the same TTL and persists the session.
    AuthState::instance().authenticate(client_ip, ttl_s);

    if (!saveToFile()) {
        Serial.println(F("[VOUCHER] WARNING: redeem — persist failed"));
    }
    return REDEEM_OK;
}

// ---------------------------------------------------------------------------
// UPDATE: revoke / suspend / activate
// ---------------------------------------------------------------------------

VoucherEngine::ToggleResult VoucherEngine::revoke(uint32_t id)
{
    VoucherEntry *v = nullptr;
    for (uint32_t i = 0; i < m_count; ++i) {
        if (m_table[i].id == id) { v = &m_table[i]; break; }
    }
    if (!v) {
        return TOGGLE_NOT_FOUND;
    }
    if (v->used) {
        // Already consumed — still disable it (admin may want to prevent
        // any future reuse), but log a warning.
        Serial.printf("[VOUCHER] revoke id=%lu on USED voucher %s\n",
                      (unsigned long)id, v->code);
    }
    if (v->active) {
        v->active = false;
        // m_active_count tracks "active AND not used" (see activeCount()).
        // A redeemed voucher already left the active pool at redeem(), so
        // suspending it must not decrement the counter a second time.
        if (!v->used) {
            --m_active_count;
        }
        if (!saveToFile()) {
            Serial.println(F("[VOUCHER] WARNING: revoke — persist failed"));
        }
    }
    return TOGGLE_OK;
}

VoucherEngine::ToggleResult VoucherEngine::suspend(uint32_t id)
{
    return revoke(id); // alias — same effect
}

bool VoucherEngine::getCodeById(uint32_t id, char out[10]) const
{
    for (uint32_t i = 0; i < m_count; ++i) {
        if (m_table[i].id == id) {
            snprintf(out, 10, "%s", m_table[i].code);
            return true;
        }
    }
    return false;
}

VoucherEngine::ToggleResult VoucherEngine::activate(uint32_t id)
{
    VoucherEntry *v = nullptr;
    for (uint32_t i = 0; i < m_count; ++i) {
        if (m_table[i].id == id) { v = &m_table[i]; break; }
    }
    if (!v) {
        return TOGGLE_NOT_FOUND;
    }
    if (!v->active) {
        // Re-enabling a suspended voucher works for both unused vouchers and
        // used ones (e.g. a live voucher that was suspended, which cut its
        // session). A used voucher stays assigned to its client — the admin
        // can reconnect that client via "Authorize" in the Clients panel.
        v->active = true;
        if (!v->used) {
            ++m_active_count;
        }
        if (!saveToFile()) {
            Serial.println(F("[VOUCHER] WARNING: activate — persist failed"));
        }
    }
    return TOGGLE_OK;
}

// ---------------------------------------------------------------------------
// DELETE
// ---------------------------------------------------------------------------

VoucherEngine::DeleteResult VoucherEngine::removeSingle(uint32_t id)
{
    for (uint32_t i = 0; i < m_count; ++i) {
        if (m_table[i].id == id) {
            if (m_table[i].active && !m_table[i].used) {
                --m_active_count;
            }
            // Shift the tail down one slot.
            for (uint32_t j = i; j + 1 < m_count; ++j) {
                m_table[j] = m_table[j + 1];
            }
            --m_count;
            if (!saveToFile()) {
                Serial.println(F("[VOUCHER] WARNING: delete — persist failed"));
            }
            return DELETE_OK;
        }
    }
    return DELETE_NOT_FOUND;
}

VoucherEngine::DeleteResult VoucherEngine::removeMultiple(const uint32_t *ids,
                                                          uint32_t count)
{
    if (!ids || count == 0) {
        return DELETE_NONE;
    }

    uint32_t deleted = 0;
    for (uint32_t k = 0; k < count; ++k) {
        for (uint32_t i = 0; i < m_count; ++i) {
            if (m_table[i].id == ids[k]) {
                if (m_table[i].active && !m_table[i].used) {
                    --m_active_count;
                }
                for (uint32_t j = i; j + 1 < m_count; ++j) {
                    m_table[j] = m_table[j + 1];
                }
                --m_count;
                ++deleted;
                break;
            }
        }
    }

    if (deleted > 0 && !saveToFile()) {
        Serial.println(F("[VOUCHER] WARNING: bulk delete — persist failed"));
    }
    return (deleted > 0) ? DELETE_OK : DELETE_NOT_FOUND;
}

// ---------------------------------------------------------------------------
// Maintenance — compaction
// ---------------------------------------------------------------------------

uint32_t VoucherEngine::compact()
{
    const uint32_t now = epoch_now();
    uint32_t removed = 0;

    uint32_t w = 0;
    for (uint32_t r = 0; r < m_count; ++r) {
        const VoucherEntry &e = m_table[r];
        bool stale = false;
        if (e.used && e.used_at != 0 &&
            (now - e.used_at) >= VOUCHER_STALE_S) {
            stale = true; // used > 24 h ago
        } else if (!e.active && e.created_at != 0 &&
                   (now - e.created_at) >= VOUCHER_STALE_S) {
            stale = true; // revoked > 24 h ago
        }
        if (stale) {
            ++removed;
        } else {
            if (w != r) {
                m_table[w] = m_table[r];
            }
            ++w;
        }
    }
    m_count = w;

    // Recompute the active counter (cheap; table <= MAX_VOUCHERS). "Active" means
    // redeemable: active flag set AND not yet used (matches activeCount()).
    m_active_count = 0;
    for (uint32_t i = 0; i < m_count; ++i) {
        if (m_table[i].active && !m_table[i].used) {
            ++m_active_count;
        }
    }

    if (removed > 0) {
        if (!saveToFile()) {
            Serial.println(F("[VOUCHER] WARNING: compact — persist failed"));
        }
        Serial.printf("[VOUCHER] Compact complete: removed %lu stale "
                      "voucher(s)\n", (unsigned long)removed);
    }
    return removed;
}

// ---------------------------------------------------------------------------
// Query helpers
// ---------------------------------------------------------------------------

uint32_t VoucherEngine::usedCount() const
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < m_count; ++i) {
        if (m_table[i].used) {
            ++n;
        }
    }
    return n;
}

uint32_t VoucherEngine::activeCount() const
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < m_count; ++i) {
        if (m_table[i].active && !m_table[i].used) {
            ++n;
        }
    }
    return n;
}

const VoucherEntry *VoucherEngine::entryAt(uint32_t index) const
{
    if (index >= m_count) {
        return nullptr;
    }
    return &m_table[index];
}

const VoucherEntry *VoucherEngine::findById(uint32_t id) const
{
    for (uint32_t i = 0; i < m_count; ++i) {
        if ((uint32_t)m_table[i].id == id) {
            return &m_table[i];
        }
    }
    return nullptr;
}

const VoucherEntry *VoucherEngine::findByCode(const char *code) const
{
    if (!code || !code[0]) {
        return nullptr;
    }
    for (uint32_t i = 0; i < m_count; ++i) {
        if (strcmp(m_table[i].code, code) == 0) {
            return &m_table[i];
        }
    }
    return nullptr;
}

const VoucherEntry *VoucherEngine::findUsedByMac(const uint8_t mac[6]) const
{
    if (!mac || macIsZero(mac)) {
        return nullptr;
    }
    const VoucherEntry *best = nullptr;
    for (uint32_t i = 0; i < m_count; ++i) {
        const VoucherEntry *e = &m_table[i];
        if (e->used && !macIsZero(e->used_by_mac) &&
            macEquals(e->used_by_mac, mac)) {
            if (!best || e->used_at >= best->used_at) {
                best = e;
            }
        }
    }
    return best;
}

bool VoucherEngine::clockValid()
{
    // A successful SNTP sync in this boot makes time() real; TimeManager
    // tracks that state (isValid() also re-checks time()).
    return TimeManager::instance().isValid();
}

uint32_t VoucherEngine::ttlSecondsFor(const VoucherEntry &e) const
{
    if (e.custom_ttl_min != 0) {
        if (customTtlUnlimited(e.custom_ttl_min)) {
            return 0;   // unlimited
        }
        const uint32_t v = customTtlValue(e.custom_ttl_min);
        if (customTtlInDays(e.custom_ttl_min)) {
            const uint32_t days = (v > CUSTOM_TTL_MAX_DAYS) ? CUSTOM_TTL_MAX_DAYS : v;
            return days * 86400UL;
        }
        return v * 60UL;
    }
    if (m_pm) {
        const PackageDef *pkg = m_pm->getById(e.package_id);
        if (pkg) {
            if (pkg->ttl_minutes == 0) {
                return 0;   // unlimited package
            }
            uint32_t mins = pkg->ttl_minutes;
            if (mins > PACKAGE_TTL_MINUTES_MAX) mins = PACKAGE_TTL_MINUTES_MAX;
            return mins * 60UL;
        }
    }
    return AUTH_DEFAULT_TTL_S;
}

uint32_t VoucherEngine::expiresAtEpoch(const VoucherEntry &e)
{
    if (e.valid_days == 0 || e.created_at == 0) {
        return 0;
    }
    return e.created_at + (uint32_t)e.valid_days * 86400UL;
}

uint32_t VoucherEngine::epochNow()
{
    return epoch_now();
}

const char *VoucherEngine::resultMessage(RedeemResult r) const
{
    switch (r) {
        case REDEEM_OK:                    return "connected";
        case CODE_NOT_FOUND:               return "voucher not found";
        case CODE_ALREADY_USED:            return "this voucher has already been used";
        case CODE_ALREADY_USED_SAME_MAC:   return "already connected";
        case CODE_REVOKED:                 return "voucher revoked";
        case CODE_EXPIRED:                 return "voucher expired";
        case CODE_CLOCK_INVALID:           return "clock not synchronized";
    }
    return "unknown result";
}

const char *VoucherEngine::toggleMessage(ToggleResult r) const
{
    switch (r) {
        case TOGGLE_OK:            return "ok";
        case TOGGLE_NOT_FOUND:     return "voucher not found";
        case TOGGLE_NOT_REMOVABLE: return "voucher already used — cannot toggle";
    }
    return "unknown result";
}

const char *VoucherEngine::deleteMessage(DeleteResult r) const
{
    switch (r) {
        case DELETE_OK:          return "deleted";
        case DELETE_NOT_FOUND:   return "voucher not found";
        case DELETE_NONE:        return "nothing deleted";
    }
    return "unknown result";
}

void VoucherEngine::formatIso8601(uint32_t epoch, char *out, size_t out_sz)
{
    // Civil-from-days algorithm (Howard Hinnant), UTC only.
    uint32_t days = epoch / 86400UL;
    uint32_t secs = epoch % 86400UL;
    uint32_t hh = secs / 3600UL;
    uint32_t mm = (secs % 3600UL) / 60UL;
    uint32_t ss = secs % 60UL;

    // days since 1970-01-01 -> y/m/d
    uint32_t z = days + 719468UL;             // shift to 0000-03-01 epoch
    uint32_t era = z / 146097UL;
    uint32_t doe = z - era * 146097UL;
    uint32_t yoe = (doe - doe / 1460UL + doe / 36524UL - doe / 146096UL) / 365UL;
    uint32_t y = yoe + era * 400UL;
    uint32_t doy = doe - (365UL * yoe + yoe / 4UL - yoe / 100UL);
    uint32_t mp = (5UL * doy + 2UL) / 153UL;
    uint32_t d = doy - (153UL * mp + 2UL) / 5UL + 1UL;
    // mp is the March-based month index (0 = March .. 9 = December,
    // 10 = January, 11 = February) — map back to calendar months.
    uint32_t m = (mp < 10UL) ? (mp + 3UL) : (mp - 9UL);
    if (m <= 2) {
        ++y;
    }

    snprintf(out, out_sz, "%04u-%02u-%02uT%02u:%02u:%02uZ",
             (unsigned)y, (unsigned)m, (unsigned)d,
             (unsigned)hh, (unsigned)mm, (unsigned)ss);
}

// ---------------------------------------------------------------------------
// Persistence — manual JSON, STREAMED (no ArduinoJson, no big static buffer)
// ---------------------------------------------------------------------------

bool VoucherEngine::saveToFile() const
{
    File tmp = LittleFS.open(VOUCHERS_TMP_PATH, "w");
    if (!tmp) {
        Serial.println(F("[VOUCHER] save: tmp open failed"));
        return false;
    }

    tmp.printf("{\n  \"schema_version\": 1,\n  \"next_id\": %lu,\n"
               "  \"vouchers\": [\n",
               (unsigned long)m_next_id);

    char ip_str[16];
    char mac_str[18];
    for (uint32_t i = 0; i < m_count; ++i) {
        const VoucherEntry &e = m_table[i];
        // used_by_mac is authoritative. used_by_ip is a best-effort live
        // display field derived from ClientTracker (empty when the device is
        // offline); the loader ignores it.
        ip_str[0] = '\0';
        mac_str[0] = '\0';
        if (e.used && !macIsZero(e.used_by_mac)) {
            macToStr(e.used_by_mac, mac_str);
            uint32_t live_ip = 0;
            if (ClientTracker::instance().ipForMac(e.used_by_mac, live_ip) &&
                live_ip != 0) {
                ipToString(live_ip, ip_str, sizeof(ip_str));
            }
        }
        tmp.printf("    {\"id\":%u,\"code\":\"%s\",\"active\":%s,"
                   "\"created_at\":%lu,\"package_id\":%u,\"used\":%s,"
                   "\"used_by_ip\":\"%s\",\"used_by_mac\":\"%s\",\"used_at\":%lu,"
                   "\"valid_days\":%u,\"custom_ttl_min\":%u}%s\n",
                   (unsigned)e.id, e.code, e.active ? "true" : "false",
                   (unsigned long)e.created_at, (unsigned)e.package_id,
                   e.used ? "true" : "false", ip_str, mac_str,
                   (unsigned long)e.used_at,
                   (unsigned)e.valid_days, (unsigned)e.custom_ttl_min,
                   (i + 1 < m_count) ? "," : "");
    }

    tmp.printf("  ]\n}\n");
    tmp.close();

    // Atomic swap: remove stale target, rename tmp over it.
    if (LittleFS.exists(VOUCHERS_JSON_PATH)) {
        LittleFS.remove(VOUCHERS_JSON_PATH);
    }
    if (!LittleFS.rename(VOUCHERS_TMP_PATH, VOUCHERS_JSON_PATH)) {
        Serial.println(F("[VOUCHER] save: rename failed"));
        LittleFS.remove(VOUCHERS_TMP_PATH);
        return false;
    }
    return true;
}

// Parse one voucher line (field order as written by saveToFile, but the
// extractors are key-based so order does not matter).
static bool parseVoucherLine(char *line, VoucherEntry &out)
{
    VoucherEntry e;
    memset(&e, 0, sizeof(e));

    auto extractNum = [&](const char *key, uint32_t &dst) -> bool {
        char *k = strstr(line, key);
        if (!k) return false;
        k = strchr(k + strlen(key), ':');
        if (!k) return false;
        dst = (uint32_t)strtoul(k + 1, nullptr, 10);
        return true;
    };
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
    auto extractBool = [&](const char *key, bool &dst) -> bool {
        char *k = strstr(line, key);
        if (!k) return false;
        k = strchr(k + strlen(key), ':');
        if (!k) return false;
        dst = (strstr(k, "true") != nullptr);
        return true;
    };

    uint32_t num = 0;
    if (!extractNum("\"id\"", num) || num == 0) {
        return false;
    }
    // Out-of-range ids from old/restored files become 0 and are remapped by
    // loadFromFile() (unique 1..65535).
    e.id = (num <= 0xFFFFUL) ? (uint16_t)num : 0;

    char code[10];
    if (!extractStr("\"code\"", code, sizeof(code))) {
        return false;
    }
    // Validate the code shape before accepting the entry.
    if (strlen(code) != 9 || code[4] != '-') {
        return false;
    }
    memcpy(e.code, code, sizeof(e.code));

    bool active = false;
    bool used = false;
    if (!extractBool("\"active\"", active)) {
        return false;
    }
    if (!extractNum("\"created_at\"", num)) {
        return false;
    }
    e.created_at = num;
    if (!extractNum("\"package_id\"", num)) {
        return false;
    }
    e.package_id = (uint8_t)num;
    if (!extractBool("\"used\"", used)) {
        return false;
    }
    e.active = active;
    e.used = used;

    // MAC binding (new format). Older files only have used_by_ip, which is
    // tolerated; such used entries load as unbound (all-zero MAC).
    char mac_str[18];
    if (used && extractStr("\"used_by_mac\"", mac_str, sizeof(mac_str))) {
        uint8_t mac[6];
        if (macFromStr(mac_str, mac)) {
            memcpy(e.used_by_mac, mac, 6);
        }
    }
    if (extractNum("\"used_at\"", num)) {
        e.used_at = num;
    }
    if (extractNum("\"valid_days\"", num)) {
        e.valid_days = (uint8_t)num;
    }
    if (extractNum("\"custom_ttl_min\"", num)) {
        e.custom_ttl_min = (uint16_t)num;
    }

    out = e;
    return true;
}

bool VoucherEngine::loadFromFile()
{
    if (!LittleFS.exists(VOUCHERS_JSON_PATH)) {
        return false;
    }

    File f = LittleFS.open(VOUCHERS_JSON_PATH, "r");
    if (!f) {
        Serial.println(F("[VOUCHER] open failed"));
        return false;
    }

    m_count = 0;
    m_active_count = 0;
    m_next_id = 1;

    // Line buffer on the heap while loading (loadFromFile is called once at
    // boot; keeps 256 bytes off the 4 KB cont stack).
    char *line = (char *)malloc(256);
    if (!line) {
        f.close();
        return false;
    }
    while (f.readBytesUntil('\n', line, 255) > 0) {
        line[255] = '\0';

        // Track the next auto-increment ID from the header line.
        char *nid = strstr(line, "\"next_id\"");
        if (nid) {
            nid = strchr(nid + 9, ':');
            if (nid) {
                uint32_t v = (uint32_t)strtoul(nid + 1, nullptr, 10);
                if (v > m_next_id) {
                    m_next_id = v;
                }
            }
            continue;
        }
        if (strstr(line, "\"vouchers\"")) {
            continue; // container line
        }
        if (!strstr(line, "\"code\"")) {
            continue;
        }

        VoucherEntry entry;
        if (parseVoucherLine(line, entry)) {
            // Skip duplicate codes (corrupt file safety).
            bool dup = false;
            for (uint32_t i = 0; i < m_count; ++i) {
                if (strcmp(m_table[i].code, entry.code) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup && m_count < MAX_VOUCHERS) {
                // Remap zero / duplicate ids to a fresh wrap-safe unique id.
                bool id_ok = (entry.id != 0);
                if (id_ok) {
                    for (uint32_t i = 0; i < m_count; ++i) {
                        if (m_table[i].id == entry.id) {
                            id_ok = false;
                            break;
                        }
                    }
                }
                if (!id_ok) {
                    entry.id = allocId();
                } else if ((uint32_t)entry.id >= m_next_id) {
                    m_next_id = (uint32_t)entry.id + 1;
                }
                m_table[m_count] = entry;
                if (entry.active && !entry.used) {
                    ++m_active_count;
                }
                ++m_count;
            }
        }
        // Malformed lines are skipped — the rest of the store still loads.
    }
    free(line);
    f.close();
    return m_count > 0;
}