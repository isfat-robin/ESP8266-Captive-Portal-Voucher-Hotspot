/*
 * ============================================================================
 * FAMHOTSPOT — AdminAuth  (Phase 10: admin login, rate limiting, blocklist)
 * ----------------------------------------------------------------------------
 * • Password hash auth: admin password stored as SHA-256(salt + password)
 *   in /config/admin.json (64 hex chars). Default password "admin" on first
 *   boot (printed to Serial so the operator knows to change it).
 * • Login rate limiting: max 10 attempts / 60 s per source IP (fixed RAM
 *   table of 16 IPs); excess attempts get 429.
 * • Client MAC blocklist: up to 16 MACs; blocked clients are answered with
 *   the portal but their DNS queries are refused (enforcement point lives in
 *   DnsDhcpManager, which consults isBlocked()).
 * • Session cookies: after a successful login the browser gets a random
 *   32-hex token valid for 1 day (24 h); every /admin/ API endpoint requires
 *   it. Tokens are also mirrored to /config/admin_sessions.json so a reboot
 *   does not log the administrator out before the 1-day window ends; only an
 *   explicit logout (or the 24 h expiry) revokes a token.
 *
 * Hashing: the core provides a SHA-256 implementation via the `sha256/
 * SHA256.h` header? — NOT present on ESP8266 core. We use mbedtls (bundled
 * with the ESP8266 core as `mbedtls/sha256.h`) which IS available.
 * ============================================================================
 */

#pragma once

#include <Arduino.h>

#ifndef ADMIN_MAX_ATTEMPT_IPS
// 8 attempt-IP slots (96 B) instead of 16: the hotspot caps clients at 4.
#define ADMIN_MAX_ATTEMPT_IPS 8
#endif
#ifndef ADMIN_MAX_BLOCKED_MACS
#define ADMIN_MAX_BLOCKED_MACS 16
#endif
#ifndef ADMIN_SESSION_SECONDS
#define ADMIN_SESSION_SECONDS 86400UL   // 1 day
#endif
#ifndef ADMIN_SESSION_MS
#define ADMIN_SESSION_MS (ADMIN_SESSION_SECONDS * 1000UL)
#endif
#define ADMIN_SESSION_US ((uint64_t)ADMIN_SESSION_SECONDS * 1000000ULL)

// Concurrent admin session tokens kept in RAM. Each slot is 48 B; 4 covers an
// active browser session plus a reload/re-login while saving 192 B of BSS for
// WPA2 mode (the oldest slot is evicted when full, so a new login never fails).
#ifndef ADMIN_MAX_SESSIONS
#define ADMIN_MAX_SESSIONS 4
#endif

class AdminAuth
{
public:
    AdminAuth();

    // Load /config/admin.json (hash, salt, blocklist). Creates the file with
    // the default password hash when missing.
    void begin();

    // --- login -------------------------------------------------------------
    // Attempt a login. Returns:
    //   0 = success (a session token was created; copy it out via tokenOut)
    //   1 = bad credentials
    //   2 = rate-limited (too many attempts from this IP)
    int login(uint32_t client_ip, const char *password,
              char *token_out, size_t token_sz);

    // Validate a session token. True when live.
    bool checkToken(const char *token) const;

    // Invalidate the caller's token (logout).
    void logout(const char *token);

    // Change the password (requires the current one for verification by the
    // caller; this method just rehashes + persists).
    bool setPassword(const char *new_password);

    // Hash a password with the stored salt -> 64 lowercase hex chars.
    static void hashPassword(const char *salt, const char *password,
                             char out[65]);

    // --- MAC blocklist -------------------------------------------------------
    bool isBlocked(const uint8_t mac[6]) const;
    bool blockMac(const uint8_t mac[6]);
    bool unblockMac(const uint8_t mac[6]);
    uint32_t blockedCount() const;
    // Indexed access for the admin API (NULL when out of range).
    const uint8_t *blockedAt(uint32_t index) const;

    // Number of live login sessions (diagnostics).
    uint32_t liveSessions() const;

    static AdminAuth &instance();

private:
    bool loadFromFile();
    bool saveToFile() const;
    bool saveSessions() const;
    void loadSessions();
    void pruneAttempts();
    void pruneSessions();

    char m_salt[17];        // 16 hex chars + NUL
    char m_hash[65];        // SHA-256 hex + NUL

    // Rate-limit table: (ip, first_attempt_ms, count).
    struct AttemptEntry {
        uint32_t ip;
        uint32_t window_start_ms;
        uint8_t  count;
    };
    AttemptEntry m_attempts[ADMIN_MAX_ATTEMPT_IPS];

    // Session tokens: (token[33], issued_us micros64, absolute expiry epoch).
    struct SessionToken {
        char token[33];
        uint8_t pad_[3];        // explicit padding for alignment
        uint32_t expires_epoch; // wall-clock expiry (0 = clock was invalid)
        uint64_t issued_us;     // micros64() when issued/restored
    };
    SessionToken m_sessions[ADMIN_MAX_SESSIONS];
    uint8_t m_session_count;

    uint8_t m_blocked[ADMIN_MAX_BLOCKED_MACS][6];
    uint8_t m_blocked_count;

    bool m_fs_ok;
};