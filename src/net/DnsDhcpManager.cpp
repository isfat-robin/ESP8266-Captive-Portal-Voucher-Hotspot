/*
 * ============================================================================
 * FAMHOTSPOT — DnsDhcpManager.cpp  (Phase 2a: DNS-based soft enforcement)
 * ----------------------------------------------------------------------------
 * Wire-format note: queries and answers are handled in network byte order
 * exactly as they arrive; only the small fields we rewrite (ID, flags,
 * counts, TTL) are byte-swapped with htons/htonl.
 *
 * Forwarding model (single in-flight query, like the core DNSServer
 * forwarder):
 *   1. Client query arrives on UDP/53.
 *   2. AuthState lookup on the client's source IP:
 *        - unauthenticated -> answer A/AP_IP with TTL 0 (portal redirect)
 *        - authenticated   -> rewrite the query ID, send it to the upstream
 *          resolver, remember (client, new ID) as pending.
 *   3. Any packet that arrives FROM the upstream resolver on this socket is
 *      treated as the forwarded reply: restore the original ID and relay it
 *      to the waiting client.
 * ============================================================================
 */

#include "pch.h"

#include <ESP8266WiFi.h>    // WiFi object (softAPDhcpServer, dnsIP)
#include <string.h>
#include <lwip/def.h>      // lwip_htons / lwip_ntohs / lwip_htonl

#include "net/DnsDhcpManager.h"
#include "config.h"
#include "auth/AdminAuth.h"
#include "net/ClientTracker.h"

// ---------------------------------------------------------------------------
// DNS header layout (RFC 1035, section 4.1.1) — 12 bytes, network order.
// We only ever touch the fields we need; the rest is echoed back.
// ---------------------------------------------------------------------------
#pragma pack(push, 1)
struct DnsHeaderNet {
    uint16_t id;        // query ID
    uint16_t flags;     // QR|OPCode|AA|TC|RD|RA|Z|RCODE
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
};
#pragma pack(pop)

#define DNS_FLAG_QR        0x8000  // response bit
#define DNS_FLAG_RD        0x0100  // recursion desired (echoed)
#define DNS_FLAG_RA        0x0080  // recursion available (we set it)
#define DNS_QTYPE_A        0x0001
#define DNS_QTYPE_AAAA     0x001C
#define DNS_QTYPE_ANY      0x00FF
#define DNS_QCLASS_IN      0x0001
#define DNS_RCODE_NOERROR  0x00
#define DNS_RCODE_SERVFAIL 0x02
#define DNS_RCODE_REFUSED  0x05

// ---------------------------------------------------------------------------
// Serial log throttle for per-query DNS lines.
// Windows/mobile devices on an AP with no internet retry DNS names several
// times per second; printing every query at 115200 baud blocks loop() long
// enough to starve the async web server (admin API requests timed out).
// Keep a small 6-slot cache of recently logged hosts: one line per host per
// 30 s, so the serial console stays informative without flooding.
// ---------------------------------------------------------------------------
namespace {

struct DnsLogSlot {
    char host[40];
    uint32_t at_ms;
};
const int DNS_LOG_SLOTS = 6;
const uint32_t DNS_LOG_QUIET_MS = 30000UL;
DnsLogSlot s_dns_log[DNS_LOG_SLOTS] = {};

bool dns_log_allowed(const char *host)
{
    const uint32_t now = millis();
    int free_slot = -1;
    for (int i = 0; i < DNS_LOG_SLOTS; ++i) {
        DnsLogSlot &s = s_dns_log[i];
        if (s.host[0] == '\0' ||
            (uint32_t)(now - s.at_ms) > DNS_LOG_QUIET_MS) {
            s.host[0] = '\0';
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if (strncmp(s.host, host, sizeof(s.host) - 1) == 0) {
            return false;   // already reported within the quiet window
        }
    }
    const int slot = (free_slot >= 0) ? free_slot
                                      : (int)((now / 37UL) % DNS_LOG_SLOTS);
    snprintf(s_dns_log[slot].host, sizeof(s_dns_log[slot].host), "%s", host);
    s_dns_log[slot].at_ms = now;
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// Construction / lifecycle
// ---------------------------------------------------------------------------

DnsDhcpManager::DnsDhcpManager()
{
    for (uint8_t i = 0; i < kFwdSlots; ++i) {
        m_fwd[i].used = false;
    }
}

DnsDhcpManager::~DnsDhcpManager()
{
    if (m_started) {
        m_udp.stop();
        m_started = false;
    }
}

DnsDhcpManager& DnsDhcpManager::instance()
{
    static DnsDhcpManager s_instance;
    return s_instance;
}

bool DnsDhcpManager::begin(IPAddress ap_ip)
{
    m_ap_ip = ap_ip;

    // Point the SoftAP DHCP server at the AP IP as the clients' DNS server,
    // so every client query reaches this responder first. (The core DHCP
    // server keeps assigning leases as usual — we only change option 6.)
    // NOTE: called before/after softAP() both work; the value is read at
    // OFFER/ACK time.
    WiFi.softAPDhcpServer().setDns(ap_ip);

    if (m_udp.begin(FDM_DNS_PORT) != 1) {
        Serial.println(F("[DNS] FATAL: could not bind UDP/53 (socket unavailable)"));
        return false;
    }
    m_started = true;

    Serial.printf("[DNS] responder listening on 0.0.0.0:%d — portal IP %s\n",
                  FDM_DNS_PORT, ap_ip.toString().c_str());
    Serial.printf("[DNS] DHCP option 6 (DNS) set to %s for all hotspot clients\n",
                  ap_ip.toString().c_str());
    return true;
}

void DnsDhcpManager::set_ap_ip(IPAddress ap_ip)
{
    if (!ap_ip) {
        return;
    }
    m_ap_ip = ap_ip;
    WiFi.softAPDhcpServer().setDns(ap_ip);
    Serial.printf("[DNS] portal IP updated to %s\n",
                  ap_ip.toString().c_str());
}

void DnsDhcpManager::on_station_got_ip()
{
    // Cache the resolver the upstream router handed us.
    IPAddress dns0 = WiFi.dnsIP(0);
    if (dns0) {
        m_upstream_dns = dns0;
        Serial.printf("[DNS] upstream resolver cached: %s\n",
                      m_upstream_dns.toString().c_str());
    } else {
        Serial.println(F("[DNS] WARNING: STA got IP but no DNS server advertised"));
    }

    // (Re)bind if begin() had not run yet (defensive; main.cpp starts it
    // before any client traffic).
    if (!m_started) {
        begin(m_ap_ip ? m_ap_ip : WiFi.softAPIP());
    }
}

// ---------------------------------------------------------------------------
// Question parsing
// ---------------------------------------------------------------------------

bool DnsDhcpManager::parse_question(const uint8_t *pkt, size_t len,
                                    DnsQuestion &out) const
{
    if (len < sizeof(DnsHeaderNet) + 1) {
        return false;
    }
    const DnsHeaderNet *hdr = reinterpret_cast<const DnsHeaderNet *>(pkt);
    if (lwip_ntohs(hdr->qdcount) != 1) {
        return false; // we only handle single-question queries
    }

    size_t off = sizeof(DnsHeaderNet);
    // Walk the QNAME labels: [len][bytes]... terminated by 0.
    while (off < len) {
        uint8_t label_len = pkt[off];
        if (label_len == 0) {
            ++off; // terminating root label
            break;
        }
        if ((label_len & 0xC0) != 0) {
            return false; // compression pointer — not expected in queries
        }
        off += 1 + label_len;
        if (off > len) {
            return false;
        }
    }

    // After the name: QTYPE (2) + QCLASS (2)
    if (off + 4 > len) {
        return false;
    }
    out.qname = pkt + sizeof(DnsHeaderNet);
    out.qname_len = (uint16_t)(off - sizeof(DnsHeaderNet));
    uint16_t qtype_nbo, qclass_nbo;
    memcpy(&qtype_nbo, pkt + off, 2);
    memcpy(&qclass_nbo, pkt + off + 2, 2);
    out.qtype = lwip_ntohs(qtype_nbo);
    out.qclass = lwip_ntohs(qclass_nbo);
    out.qend = (uint16_t)(off + 4);
    return true;
}

void DnsDhcpManager::hostname_of(const DnsQuestion &q, char *out,
                                 size_t out_sz) const
{
    // Decode "label.label.\0" into printable form (fits in out_sz). Bounds are
    // checked on EVERY write: DNS names can be up to 255 bytes wire length and
    // a stack overflow here corrupted processNextRequest's frame (random soft
    // resets when a long hostname was queried).
    if (out_sz == 0) {
        return;
    }
    size_t o = 0;
    size_t i = 0;
    while (i < q.qname_len && o + 1 < out_sz) {
        const uint8_t label_len = q.qname[i];
        if (label_len == 0 || (label_len & 0xC0) != 0) {
            break;
        }
        if (o > 0 && o + 1 < out_sz) {
            out[o++] = '.';
        }
        for (uint8_t j = 0;
             j < label_len && (size_t)i + 1 + j < q.qname_len && o + 1 < out_sz;
             ++j) {
            char c = (char)q.qname[i + 1 + j];
            if (c < 0x20 || c > 0x7E) {
                c = '?';
            }
            out[o++] = c;
        }
        const size_t next = i + 1 + (size_t)label_len;
        if (next <= i) {
            break;
        }
        i = next;
    }
    out[o] = '\0';
}

// ---------------------------------------------------------------------------
// Response builders
// ---------------------------------------------------------------------------

// (The former Android "additional A record" CNAME synthesizer was removed:
// no real Windows/Android probe ever sends that query shape, and when it did
// fire it emitted a QNAME CNAME QNAME self-reference that strict stub
// resolvers can reject. Every unauthenticated A/ANY query now gets the same
// plain, RFC-1035 A answer.)
void DnsDhcpManager::send_answer_a(const uint8_t *pkt, const DnsQuestion &q,
                                   IPAddress answer_ip, uint32_t ttl_s)
{
    // Echo ONLY header + question, and zero the NS/AR counts. The old code
    // copied the whole query (including any EDNS0 OPT record in the additional
    // section) and appended the answer after it, leaving a malformed packet
    // that stricter stub resolvers (iOS/macOS/Windows) rejected.
    const size_t qlen = q.qend;
    if (qlen + 16 > FDM_MAX_PACKET) {
        return; // no room for an answer section — drop
    }

    // Stream the reply as header + question + answer directly to the UDP
    // socket in small pieces (no 512-byte stack copy of the outgoing packet:
    // DNS runs on the 4 KB cont stack inside loop()).
    DnsHeaderNet h = *reinterpret_cast<const DnsHeaderNet *>(pkt);
    h.flags = lwip_htons(DNS_FLAG_QR | DNS_FLAG_RA |
                         (lwip_ntohs(h.flags) & DNS_FLAG_RD));
    h.ancount = lwip_htons(1);
    h.nscount = 0;
    h.arcount = 0;

    // Answer RR: NAME ptr (0xC00C) | TYPE A | CLASS IN | TTL | RDLEN 4 | RDATA
    uint8_t rr[16];
    const uint16_t name_ptr = lwip_htons(0xC000 | (uint16_t)sizeof(DnsHeaderNet));
    const uint16_t type_a = lwip_htons(DNS_QTYPE_A);
    const uint16_t class_in = lwip_htons(DNS_QCLASS_IN);
    const uint32_t ttl_nbo = lwip_htonl(ttl_s);
    const uint16_t rdlen = lwip_htons(4);
    // IPv4 RDATA: 4 bytes, network order (v4() is the raw uint32 view)
    const uint32_t addr_nbo = (uint32_t)answer_ip;
    memcpy(rr + 0, &name_ptr, 2);
    memcpy(rr + 2, &type_a, 2);
    memcpy(rr + 4, &class_in, 2);
    memcpy(rr + 6, &ttl_nbo, 4);
    memcpy(rr + 10, &rdlen, 2);
    memcpy(rr + 12, &addr_nbo, 4);

    m_udp.beginPacket(m_udp.remoteIP(), m_udp.remotePort());
    m_udp.write(reinterpret_cast<const uint8_t *>(&h), sizeof(h));
    if (qlen > sizeof(DnsHeaderNet)) {
        m_udp.write(pkt + sizeof(DnsHeaderNet),
                    qlen - sizeof(DnsHeaderNet));   // question echoed verbatim
    }
    m_udp.write(rr, sizeof(rr));
    m_udp.endPacket();
}

void DnsDhcpManager::send_response_raw(const uint8_t *pkt, const DnsQuestion &q,
                                       uint8_t rcode)
{
    const size_t qlen = q.qend;
    if (qlen > FDM_MAX_PACKET) {
        return;
    }
    if (qlen < sizeof(DnsHeaderNet)) {
        return;
    }
    DnsHeaderNet h = *reinterpret_cast<const DnsHeaderNet *>(pkt);
    h.flags = lwip_htons(DNS_FLAG_QR | DNS_FLAG_RA | rcode |
                         (lwip_ntohs(h.flags) & DNS_FLAG_RD));
    h.ancount = 0;
    h.nscount = 0;
    h.arcount = 0;

    m_udp.beginPacket(m_udp.remoteIP(), m_udp.remotePort());
    m_udp.write(reinterpret_cast<const uint8_t *>(&h), sizeof(h));
    if (qlen > sizeof(DnsHeaderNet)) {
        m_udp.write(pkt + sizeof(DnsHeaderNet),
                    qlen - sizeof(DnsHeaderNet));
    }
    m_udp.endPacket();
}

// ---------------------------------------------------------------------------
// Main receive path
// ---------------------------------------------------------------------------

void DnsDhcpManager::processNextRequest()
{
    if (!m_started) {
        return;
    }

    const int packet_size = m_udp.parsePacket();
    if (packet_size <= 0) {
        return;
    }
    if ((size_t)packet_size > FDM_MAX_PACKET ||
        (size_t)packet_size < sizeof(DnsHeaderNet) + 4) {
        return; // oversized or truncated — ignore
    }

    uint8_t *pkt = m_pkt;   // BSS scratch (was a 512-byte stack frame)
    const size_t len = (size_t)m_udp.read(pkt, packet_size);
    if (len < sizeof(DnsHeaderNet)) {
        return;
    }

    const IPAddress client_ip = m_udp.remoteIP();
    const uint16_t client_port = m_udp.remotePort();
    const DnsHeaderNet *hdr = reinterpret_cast<const DnsHeaderNet *>(pkt);

    // ---- Packet from the upstream resolver => forwarded reply -------------
    if (m_upstream_dns && client_ip == m_upstream_dns) {
        const uint16_t rid = lwip_ntohs(hdr->id);
        for (uint8_t s = 0; s < kFwdSlots; ++s) {
            FwdPending &p = m_fwd[s];
            if (p.used && p.sent_id == rid) {
                relay_upstream_reply(pkt, len, p.client_ip, p.client_port,
                                     p.client_id);
                p.used = false;
                return;
            }
        }
        // Unsolicited or already-timed-out reply — drop.
        Serial.println(F("[DNS] stale upstream reply dropped"));
        return;
    }

    // ---- Client query ------------------------------------------------------
    if ((lwip_ntohs(hdr->flags) & DNS_FLAG_QR) != 0) {
        return; // not a query
    }

    // Expire stale forward slots (client gave up / reply lost).
    {
        const uint32_t now_ms = millis();
        for (uint8_t s = 0; s < kFwdSlots; ++s) {
            if (m_fwd[s].used &&
                (uint32_t)(now_ms - m_fwd[s].started_ms) > kFwdTimeoutMs) {
                m_fwd[s].used = false;
                Serial.println(F("[DNS] forward slot timed out — cleared"));
            }
        }
    }

    DnsQuestion q;
    if (!parse_question(pkt, len, q)) {
        return; // malformed / unsupported — silently ignore
    }

    ++m_queries_total;

    char host[64];
    hostname_of(q, host, sizeof(host));

    const bool authed = AuthState::instance().is_authenticated(client_ip);

    // ---- Phase 11: MAC blocklist enforcement -------------------------------
    // DNS only sees the source IP; map it back to a MAC via ClientTracker
    // and refuse queries from blocked devices (they stay on the portal but
    // get no name resolution at all).
    {
        uint8_t mac[6];
        if (ClientTracker::instance().macForIp((uint32_t)client_ip, mac) &&
            AdminAuth::instance().isBlocked(mac)) {
            ++m_queries_blocked;
            send_response_raw(pkt, q, DNS_RCODE_REFUSED);
            Serial.printf("[DNS] BLOCKED-MAC %s (blocked device)\n", host);
            return;
        }
    }

    if (!authed) {
        // ---- Soft enforcement: every name resolves to the portal ----------
        // (There is no payment/bKash/Nagad walled-garden exception: an
        // unauthenticated client gets the portal for every name, and the
        // hard IP firewall in NetFilter blocks any direct/DoH traffic.)
        ++m_queries_blocked;
        if (q.qtype == DNS_QTYPE_A || q.qtype == DNS_QTYPE_ANY) {
            // Plain A answer (portal IP, TTL 0) for every unauthenticated
            // A/ANY lookup. Modern phones/PCs resolve names over A + AAAA +
            // HTTPS(65) in parallel, so the A answer alone is what steers the
            // browser/OS probe to the portal.
            send_answer_a(pkt, q, m_ap_ip, FDM_TTL_PORTAL_S);
            if (dns_log_allowed(host)) {
                Serial.printf("[DNS] BLOCK  %s -> %s (unauth, ttl=%us) "
                              "[q#%lu blocked#%lu]\n",
                              host, m_ap_ip.toString().c_str(),
                              (unsigned)FDM_TTL_PORTAL_S,
                              (unsigned long)m_queries_total,
                              (unsigned long)m_queries_blocked);
            }
        } else {
            // Non-A/ANY (AAAA, HTTPS/SVCB, MX, ...): NOERROR with zero
            // answers (NODATA). REFUSED here used to make real phone/PC
            // stub resolvers mark the whole lookup (including the parallel
            // A query) as failed, which breaks connectivity probes and the
            // captive-portal notification. NODATA is the RFC-correct "this
            // name has no records of that type" answer.
            send_response_raw(pkt, q, DNS_RCODE_NOERROR);
            if (dns_log_allowed(host)) {
                Serial.printf("[DNS] BLOCK  %s -> NODATA (qtype=%u, unauth)\n",
                              host, (unsigned)q.qtype);
            }
        }
        return;
    }

    // ---- Authenticated: forward to the upstream resolver -------------------
    if (!m_upstream_dns) {
        // Upstream link down or DNS not yet learned — serve the portal so the
        // client at least sees a working page (and a retry path). Non-A
        // queries get NODATA (never an A record with a mismatched type).
        if (q.qtype == DNS_QTYPE_A || q.qtype == DNS_QTYPE_ANY) {
            send_answer_a(pkt, q, m_ap_ip, FDM_TTL_PORTAL_S);
        } else {
            send_response_raw(pkt, q, DNS_RCODE_NOERROR);
        }
        if (dns_log_allowed(host)) {
            Serial.printf("[DNS] FALLBACK %s -> %s (no upstream DNS yet)\n",
                          host, m_ap_ip.toString().c_str());
        }
        return;
    }

    // Find a free pending slot (parallel A / AAAA / HTTPS lookups each get
    // their own slot; replies are matched by the upstream query ID).
    int slot = -1;
    for (uint8_t s = 0; s < kFwdSlots; ++s) {
        if (!m_fwd[s].used) {
            slot = (int)s;
            break;
        }
    }
    if (slot < 0) {
        // All slots busy — ask the client to retry rather than corrupting a
        // pending query's state.
        send_response_raw(pkt, q, DNS_RCODE_SERVFAIL);
        return;
    }

    // Rewrite the ID, stash pending state, forward.
    DnsHeaderNet *rw = const_cast<DnsHeaderNet *>(hdr);
    const uint16_t orig_id = lwip_ntohs(rw->id);
    // Pick a fresh pseudo-random id for the upstream leg; remember the
    // mapping so the reply can be matched and the client's ID restored.
    uint16_t new_id = (uint16_t)(millis() & 0xFFFF);
    bool clash = true;
    for (int tries = 0; tries < 16 && clash; ++tries) {
        clash = (new_id == orig_id);
        for (uint8_t s = 0; s < kFwdSlots && !clash; ++s) {
            if (m_fwd[s].used && m_fwd[s].sent_id == new_id) {
                clash = true;
            }
        }
        if (clash) {
            ++new_id;
        }
    }
    rw->id = lwip_htons(new_id);

    FwdPending &p = m_fwd[slot];
    p.client_ip = (uint32_t)client_ip;
    p.client_port = client_port;
    p.client_id = orig_id;   // ID the CLIENT expects back
    p.sent_id = new_id;      // ID we sent upstream
    p.started_ms = millis();
    p.used = true;

    // Strip the client's EDNS0 OPT / additional records before forwarding.
    // The upstream would otherwise answer up to the client's advertised UDP
    // payload size (1232-4096 B), which does not fit our 512-byte packet
    // buffer, so large replies were truncated/lost and the client saw random
    // resolution failures. Without OPT the upstream caps replies at 512 B and
    // sets TC when needed (the client then retries over TCP via NAPT).
    size_t fwd_len = len;
    if (lwip_ntohs(rw->ancount) == 0 && lwip_ntohs(rw->nscount) == 0 &&
        lwip_ntohs(rw->arcount) != 0 && q.qend <= len) {
        rw->arcount = 0;
        fwd_len = q.qend;
    }

    m_udp.beginPacket(m_upstream_dns, FDM_DNS_PORT);
    m_udp.write(pkt, fwd_len);
    if (m_udp.endPacket()) {
        ++m_queries_forwarded;
        if (dns_log_allowed(host)) {
            Serial.printf("[DNS] FWD    %s -> %s (auth, id %04X->%04X) "
                          "[q#%lu fwd#%lu]\n",
                          host, m_upstream_dns.toString().c_str(),
                          orig_id, new_id,
                          (unsigned long)m_queries_total,
                          (unsigned long)m_queries_forwarded);
        }
    } else {
        p.used = false;
        Serial.println(F("[DNS] forward send FAILED"));
    }
}

void DnsDhcpManager::relay_upstream_reply(const uint8_t *pkt, size_t len,
                                          uint32_t client_ip,
                                          uint16_t client_port,
                                          uint16_t client_id)
{
    // Restore the client's original query ID and send to the waiting client.
    if (len < sizeof(DnsHeaderNet) || len > FDM_MAX_PACKET) {
        return;
    }
    DnsHeaderNet h = *reinterpret_cast<const DnsHeaderNet *>(pkt);
    h.id = lwip_htons(client_id);

    m_udp.beginPacket(IPAddress(client_ip), client_port);
    m_udp.write(reinterpret_cast<const uint8_t *>(&h), sizeof(h));
    if (len > sizeof(DnsHeaderNet)) {
        m_udp.write(pkt + sizeof(DnsHeaderNet), len - sizeof(DnsHeaderNet));
    }
    m_udp.endPacket();
    // No per-reply Serial print — see the DNS log throttle above.
}