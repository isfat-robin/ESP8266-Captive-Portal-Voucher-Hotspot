/*
 * ============================================================================
 * FAMHOTSPOT — DnsDhcpManager.h  (Phase 2a: DNS-based soft enforcement)
 * ----------------------------------------------------------------------------
 * Responsibilities:
 *   • Run a lightweight DNS responder on UDP/53 that intercepts every query
 *     from hotspot clients.
 *   • For UNAUTHENTICATED clients: answer every A/ANY query with the AP IP
 *     (the captive-portal address) so browsers land on the portal. No
 *     payment/walled-garden exception exists (bKash/Nagad removed); hard IP
 *     enforcement lives in NetFilter.
 *   • For AUTHENTICATED clients: forward the query to the upstream resolver
 *     (WiFi.dnsIP(0), cached when STA obtains its lease) and relay the reply.
 *   • Track which clients are authenticated via AuthState (see auth/).
 *   • Keep the DHCP server on the SoftAP handing out the AP IP as the
 *     clients' DNS server, so the interception above is always in path.
 *
 * Design notes:
 *   • The core DNSServer library has no per-request hook and answers every
 *     query identically, so it cannot express per-client auth. This module
 *     implements the same wire protocol on a raw WiFiUDP socket instead
 *     (same footprint as DNSServer: one UDP pcb + one 512-byte RX buffer).
 *   • Fixed 512-byte packet buffers on the stack of processNextRequest();
 *     no dynamic allocation in the hot path.
 *   • DNS TTL for portal answers is 0 s so clients re-query quickly after
 *     authentication (prevents sticky caches pinning the portal IP).
 * ============================================================================
 */

#pragma once

#include <Arduino.h>
#include <WiFiUdp.h>
#include "auth/AuthState.h"

// DNS protocol constants (RFC 1035) — kept local so we do not depend on
// DNSServer.h internals.
#define FDM_DNS_PORT        53
#define FDM_MAX_PACKET      512
#define FDM_DNS_HEADER_LEN  12
#define FDM_TTL_PORTAL_S    0     // force re-query after auth changes
#define FDM_TTL_FORWARDED   60

// Parsed DNS question (points into the RX packet buffer — no copy).
struct DnsQuestion {
    const uint8_t *qname;   // first label byte (length-prefixed)
    uint16_t       qname_len; // total encoded length incl. terminating 0
    uint16_t       qtype;    // host byte order
    uint16_t       qclass;   // host byte order
    uint16_t       qend;     // offset just past QCLASS (answer starts here)
};

class DnsDhcpManager
{
public:
    DnsDhcpManager();
    ~DnsDhcpManager();

    // Start the DNS responder on UDP/53 and point the SoftAP DHCP server at
    // the AP IP as DNS (so clients always ask us first). `ap_ip` is the
    // portal address unauthenticated clients receive.
    bool begin(IPAddress ap_ip);

    // Update the portal address after a runtime AP IP change (keeps the DNS
    // answers and the DHCP option-6 value in sync).
    void set_ap_ip(IPAddress ap_ip);

    // Called from loop(): processes at most one pending DNS packet per call
    // (same cadence as the core DNSServer::processNextRequest).
    void processNextRequest();

    // Convenience for main.cpp / diagnostics.
    void loop() { processNextRequest(); }

    IPAddress get_ap_ip() const { return m_ap_ip; }
    IPAddress get_upstream_dns() const { return m_upstream_dns; }

    // Called by NetworkManager when STA obtains an IP: cache the upstream
    // resolver and (re)start the responder if it was not running.
    void on_station_got_ip();

    // Stats for the Serial log / /status endpoint.
    uint32_t queries_total() const { return m_queries_total; }
    uint32_t queries_blocked() const { return m_queries_blocked; }
    uint32_t queries_forwarded() const { return m_queries_forwarded; }

    static DnsDhcpManager& instance();

private:
    // Parse the question section of a received query. Returns false on
    // malformed input.
    bool parse_question(const uint8_t *pkt, size_t len, DnsQuestion &out) const;

    // Build and send an A-record answer pointing at `answer_ip`. Only the
    // header + question are echoed (additional/authority sections and their
    // counts are cleared) so EDNS0 OPT records can never corrupt the reply.
    void send_answer_a(const uint8_t *pkt, const DnsQuestion &q,
                       IPAddress answer_ip, uint32_t ttl_s);

    // Build and send an empty (no-answer) response with the given rcode.
    // Used for NODATA replies (NOERROR, zero answers) to non-A qtypes and
    // for REFUSED on blocklisted MACs.
    void send_response_raw(const uint8_t *pkt, const DnsQuestion &q,
                           uint8_t rcode);

    // Relay a forwarded reply from the upstream resolver back to the client
    // that owns the pending slot.
    void relay_upstream_reply(const uint8_t *pkt, size_t len,
                              uint32_t client_ip, uint16_t client_port,
                              uint16_t client_id);

    // Extract the queried hostname as a printable C string (max 63 chars).
    void hostname_of(const DnsQuestion &q, char *out, size_t out_sz) const;

    IPAddress m_ap_ip;          // portal address (WiFi.softAPIP())
    IPAddress m_upstream_dns;   // cached WiFi.dnsIP(0)
    WiFiUDP   m_udp;            // UDP/53 socket
    bool      m_started = false;

    // Receive buffer kept in BSS instead of on the 4 KB cont stack: DNS runs
    // inside loop() and phones send bursts of queries. processNextRequest()
    // is never re-entered, so one shared buffer is enough.
    uint8_t   m_pkt[FDM_MAX_PACKET];

    uint32_t m_queries_total = 0;
    uint32_t m_queries_blocked = 0;
    uint32_t m_queries_forwarded = 0;

    // Upstream forwarding state: several concurrent queries (phones send A +
    // AAAA + HTTPS in parallel, browsers fire a burst of names) each get a
    // pending slot keyed by the upstream query ID we assigned, so no query is
    // wrongly SERVFAIL'd while another one is waiting for the resolver.
    // 8 slots cover two parallel client bursts; 4 overflowed under phone load.
    struct FwdPending {
        uint32_t client_ip;
        uint16_t client_port;
        uint16_t client_id;     // ID the client used (restored on reply)
        uint16_t sent_id;       // ID we sent upstream (matches replies)
        uint32_t started_ms;
        bool     used;
    };
    static const uint8_t kFwdSlots = 8;
    FwdPending m_fwd[kFwdSlots];

    static const uint16_t kFwdTimeoutMs = 5000;

    // Disallow copy
    DnsDhcpManager(const DnsDhcpManager &) = delete;
    DnsDhcpManager &operator=(const DnsDhcpManager &) = delete;
};