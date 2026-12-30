/*
 * ============================================================================
 * FAMHOTSPOT — Wi-Fi Hotspot Gateway
 * ----------------------------------------------------------------------------
 * VoucherEngine — voucher store with full CRUD (Phase 4)
 * ----------------------------------------------------------------------------
 * Fixed-size RAM table (MAX_VOUCHERS = 150 entries, no dynamic allocation)
 * persisted as JSON in LittleFS at /config/vouchers.json. Voucher codes are
 * base36 (A-Z + 0-9) in XXXX-XXXX format, generated with an entropy seed from
 * the ESP MAC address + chip ID.
 *
 * Lifecycle:
 *   • begin(num_packages)      — load vouchers.json, or pre-generate starter
 *                                vouchers (5 per package) on first boot.
 *   • setPackageManager(pm)    — cross-wire so redeem() can resolve a
 *                                voucher's package TTL.
 *   • generate/redeem/revoke/suspend/activate/removeSingle/removeMultiple
 *                             — CRUD surface used by the web API.
 *   • compact()               — hourly cleanup of stale used/inactive
 *                                entries (called by SystemMonitor).
 *
 * Design notes:
 *   • Manual JSON build/parse (NO ArduinoJson). Writes STREAM entry-by-entry
 *     straight into the LittleFS file (no multi-KB static buffer); loads
 *     stream line-by-line from the file.
 *   • Atomic persistence: "<file>.tmp" written, then renamed over the target.
 *   • All timestamps are Unix epoch seconds (UTC). The ESP8266 has no RTC
 *     battery; time is approximated from millis() at boot (see epoch handling).
 *   • MAC binding: each redeemed voucher is bound to the redeeming station's
 *     MAC (used_by_mac[6]); authentication/session follows the device MAC, so
 *     reconnects after offline/reboot/DHCP IP changes do not re-charge. The
 *     admin API derives a live "used_by_ip" from ClientTracker for display
 *     only — it is not stored in RAM. To keep VoucherEntry at 32 bytes the
 *     entry id is a wrap-safe uint16_t and active/used are 1-bit flags.
 *   • AsyncWebServer callbacks are sequential on single-core ESP8266 — no
 *     mutex needed for store access.
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

class PackageManager;

// ---------------------------------------------------------------------------
// Voucher record — 32 bytes (fields ordered to minimise padding).
// 150 entries => 4,800 B static RAM (the single biggest Phase-4 cost; trimmed
// from 300 to 150 in v24o to recover ~4.8 KB of heap on the 4 KB-heap ESP8266).
// ---------------------------------------------------------------------------
struct VoucherEntry {
    uint32_t created_at;     // Unix timestamp UTC (creation time)
    uint32_t used_at;        // Unix timestamp of redemption (0 = never)
    uint16_t id;             // unique ID 1..65535 (wrap-safe allocation)
    uint16_t custom_ttl_min; // encoded per-voucher duration override:
                             //   0      = inherit package TTL
                             //   1..32767 = minutes
                             //   0x8001..0x8FFF = days (low 15 bits; max 3650)
                             //   0xFFFF = unlimited
                             // Old files (<=1440) keep their minute meaning.
    char     code[10];       // "XXXX-XXXX" base36 uppercase (9 chars + NUL)
    uint8_t  used_by_mac[6]; // station MAC bound at redemption
                             // (all zero = unbound / legacy entry)
    uint8_t  package_id;     // links to PackageManager::getById(id)->ttl
    uint8_t  valid_days;     // validity window in days from creation
                             // (0 = never expires)
    bool     active : 1;     // true = redeemable, false = suspended/revoked
    bool     used : 1;       // false = available, true = already redeemed
};

// Fields total 31 bytes and pad to 32: 150 entries stay at 4,800 B of RAM.
static_assert(sizeof(VoucherEntry) == 32, "VoucherEntry must stay 32 B");

// ---------------------------------------------------------------------------
// VoucherEngine
// ---------------------------------------------------------------------------
class VoucherEngine
{
public:
    VoucherEngine();
    ~VoucherEngine();

    // Load /config/vouchers.json. `num_packages` is the number of packages
    // available for starter generation (5 vouchers each) on first boot.
    // Returns true when the store is ready (loaded or freshly generated).
    bool begin(uint8_t num_packages);

    // Cross-wire the package table (needed by redeem() for TTL lookup).
    void setPackageManager(PackageManager *pm) { m_pm = pm; }

    // --- CREATE ------------------------------------------------------------
    // Generate one voucher for `package_id`. Writes the code (9 chars + NUL)
    // into out_code. Returns false when the table is full or the package is
    // unknown. Persists to disk immediately unless persist == false (used
    // for the first-boot starter batch, which saves once at the end).
    // custom_ttl_code (0 = package TTL) and valid_days (0 = no expiry) are
    // optional per-voucher overrides. Use encodeCustomTtl() to build the code.
    bool generate(uint8_t package_id, char out_code[10], bool persist = true,
                  uint16_t custom_ttl_code = 0, uint8_t valid_days = 0);

    // Admin-added client voucher: "ADMN-XXXX" (prefix marks it as created by
    // the administrator from the Clients panel), immediately recorded as used
    // and bound to `client_mac` and persisted. Returns false when the table is
    // full / the package is unknown / no unique code could be generated.
    bool generateAdmin(uint8_t package_id, const uint8_t client_mac[6],
                       char out_code[10]);
    static bool isAdminCode(const char *code) {
        return code && strncmp(code, "ADMN-", 5) == 0;
    }

    // Free payment-trial voucher: "PAYM-XXXX" (prefix marks an automatic
    // trial granted from the captive portal's "free internet for payment"
    // button). Recorded as used + bound to `client_mac`, with an explicit
    // custom TTL of `minutes`, persisted, and the MAC is recorded with the
    // Dhaka calendar day in /config/free_trials.json so the device can claim
    // the free trial only ONCE PER DAY (resets at local midnight; survives
    // voucher compaction and reboots; not a rolling 24 h window). Returns
    // false when the table is full, the package is unknown, the device
    // already used today's trial, or no unique code could be generated.
    bool generatePaymentTrial(uint8_t package_id, const uint8_t client_mac[6],
                              uint16_t minutes, char out_code[10]);
    static bool isPaymentTrialCode(const char *code) {
        return code && strncmp(code, "PAYM-", 5) == 0;
    }
    // True when `mac` already claimed today's (Asia/Dhaka calendar day) free
    // payment trial — checked against both PAYM- vouchers still in the RAM
    // table and the persistent per-device day ledger. A device with an active
    // package/session is separately refused by the portal endpoint, so the
    // daily reset only becomes usable again once that package ends.
    // A null / all-zero MAC returns true (identity required, fail closed).
    bool hasUsedFreeTrial(const uint8_t mac[6]) const;
    // Auto-suspend expired PAYM- trial vouchers: once the trial time is over
    // (session no longer live and voucher TTL elapsed) the entry's active
    // flag is cleared so it shows as suspended in the admin vouchers list.
    // Returns the number of entries suspended (persists if > 0).
    uint32_t expireFreeTrials();

    // --- TTL encoding helpers ----------------------------------------------
    // Per-voucher TTL fits in the existing 16-bit field (VoucherEntry stays
    // 32 B): minutes up to 32767, days up to 3650, or unlimited.
    static constexpr uint16_t CUSTOM_TTL_UNLIMITED  = 0xFFFF;
    static constexpr uint16_t CUSTOM_TTL_DAY_FLAG   = 0x8000;
    static constexpr uint16_t CUSTOM_TTL_MAX_MINUTES = 32767; // ~22.7 days
    static constexpr uint16_t CUSTOM_TTL_MAX_DAYS    = 3650;  // 10 years
    static uint16_t encodeCustomTtl(uint32_t value, bool days,
                                    bool unlimited = false);
    static bool customTtlUnlimited(uint16_t code) {
        return code == CUSTOM_TTL_UNLIMITED;
    }
    static bool customTtlInDays(uint16_t code) {
        return code != CUSTOM_TTL_UNLIMITED && (code & CUSTOM_TTL_DAY_FLAG);
    }
    static uint32_t customTtlValue(uint16_t code) {
        return (code == CUSTOM_TTL_UNLIMITED) ? 0u
                                              : (uint32_t)(code & 0x7FFFu);
    }

    // --- READ / REDEEM -----------------------------------------------------
    enum RedeemResult {
        REDEEM_OK,
        CODE_NOT_FOUND,
        CODE_ALREADY_USED,            // used by another device / no time left
        CODE_ALREADY_USED_SAME_MAC,   // used by THIS device and still active:
                                      // reconnect / idempotent already-active
        CODE_REVOKED,                 // exists but suspended/revoked
        CODE_EXPIRED,                 // past its validity window
        CODE_CLOCK_INVALID            // validity needs clock but clock unsynced + deny
    };
    // Validate + redeem. On success: marks the voucher used, binds it to the
    // caller's MAC (if known), records the timestamp, and authenticates the
    // client via AuthState for the voucher/package TTL. A voucher already
    // bound to the same MAC returns CODE_ALREADY_USED_SAME_MAC (caller decides
    // between already-active and reconnect); a different MAC is rejected with
    // CODE_ALREADY_USED. `mac` may be null/zero for legacy LAN-side callers
    // (unbound IP-keyed behaviour, like older firmware).
    RedeemResult redeem(const char *code, uint32_t client_ip,
                        const uint8_t mac[6]);

    // Validity-window policy check for an entry (returns REDEEM_OK when the
    // entry may be used, else CODE_EXPIRED / CODE_CLOCK_INVALID).
    RedeemResult checkValidity(const VoucherEntry &v) const;

    // Remaining session time (seconds) for an already-redeemed voucher,
    // derived from used_at + effective TTL. 0xFFFFFFFF = unlimited, 0 = over.
    uint32_t remainingSecondsForVoucher(const VoucherEntry &v) const;

    // --- UPDATE: revoke / suspend / activate -------------------------------
    // (Enumerators are prefixed to avoid clashing with RedeemResult's
    //  CODE_NOT_FOUND — unscoped enum members share the enclosing scope.)
    enum ToggleResult { TOGGLE_OK, TOGGLE_NOT_FOUND, TOGGLE_NOT_REMOVABLE };
    ToggleResult revoke(uint32_t id);     // set active = false (disable)
    ToggleResult suspend(uint32_t id);    // alias for revoke
    ToggleResult activate(uint32_t id);   // set active = true (re-enable;
                                          // works for suspended used vouchers too)

    // Resolve a voucher id to its stored code. Returns false when the id is
    // unknown. Used by the admin layer to cut a LIVE session when a voucher
    // is suspended/revoked (the engine itself has no session knowledge).
    bool getCodeById(uint32_t id, char out[10]) const;

    // --- DELETE ------------------------------------------------------------
    enum DeleteResult { DELETE_OK, DELETE_NOT_FOUND, DELETE_NONE };
    DeleteResult removeSingle(uint32_t id);                            // by ID
    DeleteResult removeMultiple(const uint32_t *ids, uint32_t count);  // bulk

    // --- Maintenance -------------------------------------------------------
    // Remove stale entries: used vouchers older than 24 h, or inactive ones
    // older than 24 h. Returns the number removed; persists if any removed.
    uint32_t compact();

    // --- Query helpers -----------------------------------------------------
    const char *resultMessage(RedeemResult r) const;
    const char *toggleMessage(ToggleResult r) const;
    const char *deleteMessage(DeleteResult r) const;
    uint32_t totalCount() const { return m_count; }
    // Redeemable vouchers: active AND not yet used. (Kept consistent with
    // the ?status=active list filter and the admin report.)
    uint32_t activeCount() const;
    uint32_t usedCount() const;

    // Read-only entry access for the admin API (NULL when not found).
    const VoucherEntry *entryAt(uint32_t index) const;
    const VoucherEntry *findById(uint32_t id) const;
    const VoucherEntry *findByCode(const char *code) const;
    // Most recent used voucher bound to `mac` (NULL when none).
    const VoucherEntry *findUsedByMac(const uint8_t mac[6]) const;

    // Format an (uint32_t)IPAddress-representation IPv4 as dotted decimal.
    static void ipToString(uint32_t ip, char *out, size_t out_sz);
    // Parse dotted decimal into the (uint32_t)IPAddress representation.
    static uint32_t ipFromString(const char *s);

    // Clock-failure policy (TimeManager). When NTP has never synced (AP-only
    // boot): deny=true rejects vouchers that carry a validity window instead
    // of guessing; deny=false (GRACE_ALLOW) ignores the window but the
    // session TTL is still enforced by millis()-based timers — so no extra
    // internet access is granted.
    static void setClockDeny(bool deny) { s_clock_deny = deny; }
    static bool clockDeny() { return s_clock_deny; }
    static bool clockValid();

    // Effective session TTL (seconds) for an entry: per-voucher override,
    // else the package TTL.
    uint32_t ttlSecondsFor(const VoucherEntry &e) const;

    // Expiry timestamp (epoch) for an unused voucher, 0 = never expires.
    static uint32_t expiresAtEpoch(const VoucherEntry &e);

    // Current approximate Unix epoch (seconds, UTC).
    static uint32_t epochNow();

    // Convert a Unix timestamp to "YYYY-MM-DDTHH:MM:SSZ" (UTC).
    static void formatIso8601(uint32_t epoch, char *out, size_t out_sz);

    static VoucherEngine &instance();

    static constexpr uint32_t MAX_VOUCHERS = 150;
    static constexpr uint32_t STARTER_PER_PACKAGE = 5;

private:
    bool generateInto(uint8_t package_id, VoucherEntry &out,
                      uint16_t custom_ttl_code = 0, uint8_t valid_days = 0);
    uint16_t allocId();   // wrap-safe unique 1..65535 id (0 = table full)
    static bool s_clock_deny;
    bool codeExists(const char *code) const;
    void makeCode(char out[10]);
    void makeAdminCode(char out[10]);
    void makePaymentCode(char out[10]);
    bool loadFromFile();
    bool saveToFile() const;
    // Persistent per-device daily free-trial ledger (/config/free_trials.json):
    // one "MAC dayNumber" line per device where dayNumber is the Asia/Dhaka
    // calendar day of the last claim (see dhakaDayNumber()). Streamed check /
    // atomic rewrite on claim (no RAM table, so the once-per-day rule scales
    // without BSS cost). All file reads here are byte-wise f.read() — NEVER
    // readBytesUntil/timedRead, which yield() and panic in HTTP handlers.
    int32_t trialLedgerDayFor(const uint8_t mac[6]) const; // -1 none, -2 legacy MAC-only, -3 unreadable (fail closed)
    bool trialLedgerAdd(const uint8_t mac[6], uint32_t day) const;

    VoucherEntry     m_table[MAX_VOUCHERS];
    uint32_t         m_count;         // entries currently stored
    uint32_t         m_active_count;  // subset with active == true
    uint32_t         m_next_id;       // next auto-increment ID
    bool             m_fs_ok;
    bool             m_loaded;
    bool             m_randomized;    // randomSeed() done?
    PackageManager  *m_pm;

    // Disallow copy/move (owns the 150-entry table)
    VoucherEngine(const VoucherEngine &) = delete;
    VoucherEngine &operator=(const VoucherEngine &) = delete;
};