/*
 * ============================================================================
 * FAMHOTSPOT — AuthState.cpp (Phase 2a)
 * ----------------------------------------------------------------------------
 * See AuthState.h. Fixed-size table, no heap allocation, thread-safe enough
 * for a single-loop cooperative firmware (DNS handling and session expiry
 * both run from loop(); no ISR access).
 * ============================================================================
 */

#include "pch.h"
#include "auth/AuthState.h"

static uint64_t auth_now_us()
{
    return micros64();
}

static uint64_t auth_deadline_us(uint32_t ttl_s)
{
    if (ttl_s == 0) {
        return 0;   // unlimited
    }
    return auth_now_us() + (uint64_t)ttl_s * 1000000ULL;
}

AuthState::AuthState()
{
    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        m_entries[i].ip = 0;
        m_entries[i].expires_us = 0;
        m_entries[i].used = 0;
    }
}

AuthState& AuthState::instance()
{
    static AuthState s_instance;
    return s_instance;
}

bool AuthState::authenticate(uint32_t ip, uint32_t ttl_s)
{
    if (ip == 0) {
        return false; // refuse to track "no address"
    }

    // Update in place if already tracked
    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        if (m_entries[i].used && m_entries[i].ip == ip) {
            m_entries[i].expires_us = auth_deadline_us(ttl_s);
            return true;
        }
    }

    // Find a free slot
    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        if (!m_entries[i].used) {
            m_entries[i].used = 1;
            m_entries[i].ip = ip;
            m_entries[i].expires_us = auth_deadline_us(ttl_s);
            return true;
        }
    }

    // Table full: evict the entry with the nearest expiry (simple LRU-ish)
    int oldest = 0;
    uint64_t oldest_at = UINT64_MAX;
    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        if (m_entries[i].expires_us != 0 &&
            m_entries[i].expires_us < oldest_at) {
            oldest_at = m_entries[i].expires_us;
            oldest = i;
        }
    }
    m_entries[oldest].ip = ip;
    m_entries[oldest].expires_us = auth_deadline_us(ttl_s);
    return true;
}

bool AuthState::clear(uint32_t ip)
{
    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        if (m_entries[i].used && m_entries[i].ip == ip) {
            m_entries[i].used = 0;
            m_entries[i].ip = 0;
            m_entries[i].expires_us = 0;
            return true;
        }
    }
    return false;
}

void AuthState::clearAll()
{
    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        m_entries[i].used = 0;
        m_entries[i].ip = 0;
        m_entries[i].expires_us = 0;
    }
}

bool AuthState::is_authenticated(uint32_t ip) const
{
    if (ip == 0) {
        return false;
    }

    // Lazy sweep first so a lapsed TTL is honoured even if loop() is slow.
    const_cast<AuthState*>(this)->sweepExpired();

    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        if (m_entries[i].used && m_entries[i].ip == ip) {
            if (m_entries[i].expires_us == 0 ||
                auth_now_us() < m_entries[i].expires_us) {
                return true;
            }
            // Expired: drop it right here
            const_cast<AuthState*>(this)->clear(ip);
            return false;
        }
    }
    return false;
}

bool AuthState::is_authenticated_ro(uint32_t ip) const
{
    if (ip == 0) {
        return false;
    }
    const uint64_t now = auth_now_us();
    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        if (m_entries[i].used && m_entries[i].ip == ip) {
            return m_entries[i].expires_us == 0 ||
                   now < m_entries[i].expires_us;
        }
    }
    return false;
}

uint32_t AuthState::remaining_seconds(uint32_t ip) const
{
    if (ip == 0) {
        return 0;
    }

    // Honour lazy expiry like is_authenticated() so the portal never shows a
    // stale countdown for a lapsed session.
    const_cast<AuthState*>(this)->sweepExpired();

    const uint64_t now = auth_now_us();
    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        if (m_entries[i].used && m_entries[i].ip == ip) {
            if (m_entries[i].expires_us == 0) {
                return 0xFFFFFFFFu; // "unlimited" — JS renders as ∞
            }
            if (now >= m_entries[i].expires_us) {
                return 0;
            }
            const uint64_t diff = (m_entries[i].expires_us - now) / 1000000ULL;
            return diff >= 0xFFFFFFFFULL ? 0xFFFFFFFEu : (uint32_t)diff;
        }
    }
    return 0;
}

int AuthState::count() const
{
    int n = 0;
    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        if (m_entries[i].used) {
            ++n;
        }
    }
    return n;
}

void AuthState::sweepExpired() const
{
    const uint64_t now = auth_now_us();
    for (int i = 0; i < AUTH_MAX_CLIENTS; ++i) {
        if (m_entries[i].used && m_entries[i].expires_us != 0 &&
            now >= m_entries[i].expires_us) {
            const_cast<AuthState*>(this)->clear(m_entries[i].ip);
        }
    }
}