/*
 * ============================================================================
 * FAMHOTSPOT — AuthState  (Phase 2a: DNS-based soft enforcement)
 * ----------------------------------------------------------------------------
 * Thin, allocation-free lookup table that tracks which hotspot clients are
 * currently authenticated (voucher redeemed and session still live).
 *
 * Producers:
 *   • AuthenticationManager (Phase 4) calls authenticate() after a valid
 *     voucher check.
 *   • SessionManager  (Phase 5) calls clear()/clearAll() when a session
 *     expires.
 *   • NetworkManager clears a client's entry when it disconnects from the
 *     SoftAP (WIFI_EVENT_SOFTAPMODE_STADISCONNECTED).
 *
 * Consumer:
 *   • DnsDhcpManager looks up the querying client's IP in handleDnsRequest()
 *     and answers with the portal IP (unauthenticated) or forwards the query
 *     to the upstream resolver (authenticated).
 *
 * Design notes:
 *   • Fixed array, no dynamic allocation, no String usage -> deterministic
 *     RAM cost (16 entries x 7 bytes = 112 B) and no fragmentation.
 *   • Keyed by IPv4 address (not MAC): the DNS path only knows the client's
 *     source IP. Phase 4 will keep the MAC -> IP mapping when activating a
 *     voucher and can call authenticate(ip).
 *   • Expired entries (ttl == 0) are lazy-cleared on lookup; a session-less
 *     client therefore falls back to the portal as soon as its TTL lapses.
 * ============================================================================
 */

#pragma once

#include <Arduino.h>
#include <IPAddress.h>

// Maximum number of concurrently tracked clients (RAM: 16 * 7 = 112 bytes)
#ifndef AUTH_MAX_CLIENTS
#define AUTH_MAX_CLIENTS 16
#endif

// Default session lifetime when a voucher is redeemed without an explicit TTL.
// Phase 5 (SessionManager) will compute the real value from the package.
#ifndef AUTH_DEFAULT_TTL_S
#define AUTH_DEFAULT_TTL_S (30 * 60)
#endif

struct AuthEntry {
    uint64_t expires_us; // micros64() deadline; 0 = unlimited (never expires)
    uint32_t ip;         // client IPv4, network byte order (0 = free slot)
    uint8_t  used;
};

class AuthState
{
public:
    AuthState();

    // Mark `ip` authenticated for `ttl_s` seconds (0 = unlimited).
    // Supports arbitrarily long TTLs (64-bit monotonic microsecond deadline,
    // immune to the ~24.8/49.7-day millis() limits).
    // Returns false if the table is full and `ip` was not already present.
    bool authenticate(uint32_t ip, uint32_t ttl_s = AUTH_DEFAULT_TTL_S);

    // Remove `ip` from the table (session expired / client disconnected).
    // Returns true if an entry was removed.
    bool clear(uint32_t ip);

    // Drop every entry (admin "revoke all", reboot, etc.).
    void clearAll();

    // True if `ip` currently has a live (unexpired) authentication.
    bool is_authenticated(uint32_t ip) const;

    // Read-only, side-effect-free variant for the lwIP RX fast path
    // (NetFilter): same predicate, but never sweeps/clears entries, so it is
    // safe to call from the packet-receive context.
    bool is_authenticated_ro(uint32_t ip) const;

    // Seconds left on `ip`'s live session (0 = not authenticated; huge value
    // for TTL == 0 "unlimited" entries). Read-only peek — used by the Phase 3
    // web portal's /status endpoint for the client countdown.
    uint32_t remaining_seconds(uint32_t ip) const;

    // Number of live entries (for diagnostics).
    int count() const;

    static AuthState& instance();

private:
    // Evicts entries whose TTL has lapsed. Called from is_authenticated().
    void sweepExpired() const;

    AuthEntry m_entries[AUTH_MAX_CLIENTS];
};