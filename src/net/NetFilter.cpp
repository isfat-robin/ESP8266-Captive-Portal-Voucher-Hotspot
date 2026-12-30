/*
 * ============================================================================
 * FAMHOTSPOT — NetFilter.cpp  (hard IP-layer firewall via --wrap=ip4_input)
 * ----------------------------------------------------------------------------
 * See NetFilter.h for the policy. Implementation notes:
 *
 *   • The linker flag -Wl,--wrap=ip4_input rewrites every reference to
 *     ip4_input (ethernet.o) into __wrap_ip4_input. Our wrapper inspects the
 *     unmodified IPv4 header and either drops the pbuf (pbuf_free + ERR_OK,
 *     the same ownership contract as ip4_input) or calls __real_ip4_input,
 *     which the linker resolves to the real lwIP ip4_input().
 *
 *   • This hook runs BEFORE the NAPT patch inside ip4_input (which only sees
 *     packets that pass), so a dropped packet never allocates a NAPT entry
 *     and never reaches the uplink. That also removes the root cause of
 *     "activation says active but only QUIC/YouTube works": while AUTH=no,
 *     leaked flows used to fill the 64-entry NAPT table with 30-minute TCP
 *     entries, and after activation new TCP connections came out with source
 *     port 0 (ip_napt_add returning 0 when full) and failed.
 *
 *   • The NAPT table layout comes from <lwip/napt.h> (public struct
 *     napt_table). The private struct napt_data is mirrored below and pinned
 *     with static_asserts against the framework's napt.patch (ESP8266 Arduino
 *     Core 3.1.2 / platform espressif8266 4.2.1). The exported `napt_data`
 *     pointer lets us purge entries of clients whose access lapsed and to
 *     attribute inbound replies. All table reads/writes happen inside the
 *     same lwIP RX context (main loop) that owns the NAPT table, so no
 *     locking is needed.
 *
 *   • Fixed data only (a few counters) — no heap, no large stack frame.
 * ============================================================================
 */

#include "pch.h"

#include <stddef.h>
#include <string.h>

#include <user_interface.h>       // SOFTAP_IF
#include <lwip/ip.h>
#include <lwip/ip4.h>
#include <lwip/netif.h>
#include <lwip/pbuf.h>
#include <lwip/def.h>
#include <lwip/napt.h>            // struct napt_table + IP_NAPT_TIMEOUT_*
#include <lwip/prot/ip4.h>
#include <lwip/prot/ip.h>         // IP_PROTO_TCP / UDP / ICMP

#include "net/NetFilter.h"
#include "auth/AuthState.h"
#include "auth/AdminAuth.h"
#include "net/ClientTracker.h"

// ---------------------------------------------------------------------------
// lwIP NAPT table data (private struct napt_data defined in ip4.c)
// ---------------------------------------------------------------------------
//   struct napt_data {
//     struct napt_table *table;            // offset 0
//     struct portmap_table *portmap_table; // 4
//     int nr_active_tcp;                   // 8
//     int nr_active_udp;                   // 12
//     int nr_active_icmp;                  // 16
//     u16_t list;                          // 20
//     u16_t list_last;                     // 22
//     u16_t free;                          // 24
//     u16_t napt_max;                      // 26
//     u8_t portmap_max;                    // 28
//   };                                     // sizeof == 32
// ---------------------------------------------------------------------------
struct NaptData {
    struct napt_table *table;
    struct portmap_table *portmap_table;
    int        nr_active_tcp;
    int        nr_active_udp;
    int        nr_active_icmp;
    uint16_t   list;
    uint16_t   list_last;
    uint16_t   free_head;
    uint16_t   napt_max;
    uint8_t    portmap_max;
};
static_assert(sizeof(struct napt_table) == 24, "napt_table layout mismatch");
static_assert(offsetof(NaptData, table) == 0, "napt_data layout mismatch");
static_assert(offsetof(NaptData, portmap_table) == 4, "napt_data layout mismatch");
static_assert(offsetof(NaptData, nr_active_tcp) == 8, "napt_data layout mismatch");
static_assert(offsetof(NaptData, nr_active_udp) == 12, "napt_data layout mismatch");
static_assert(offsetof(NaptData, nr_active_icmp) == 16, "napt_data layout mismatch");
static_assert(offsetof(NaptData, list) == 20, "napt_data layout mismatch");
static_assert(offsetof(NaptData, list_last) == 22, "napt_data layout mismatch");
static_assert(offsetof(NaptData, free_head) == 24, "napt_data layout mismatch");
static_assert(offsetof(NaptData, napt_max) == 26, "napt_data layout mismatch");
static_assert(offsetof(NaptData, portmap_max) == 28, "napt_data layout mismatch");

// C global exported by lwIP's ip4.o (struct napt_data *napt_data = NULL).
extern "C" NaptData *napt_data;

namespace {

const uint16_t kNaptNoIdx = 0xFFFFu;
const uint8_t kProtoIcmp = IP_PROTO_ICMP;
const uint8_t kProtoTcp = IP_PROTO_TCP;
const uint8_t kProtoUdp = IP_PROTO_UDP;

const uint32_t kSweepIntervalMs = 1000UL;

uint32_t s_drops_ap = 0;
uint32_t s_drops_sta = 0;
uint32_t s_purged_napt = 0;
uint32_t s_evicted_napt = 0;
uint32_t s_last_sweep_ms = 0;

// ---------------------------------------------------------------------------
// Helpers (all addresses are 32-bit network order, like ip4_addr_t.addr,
// IPAddress casts and AuthState keys)
// ---------------------------------------------------------------------------

inline bool in_subnet(uint32_t ip, uint32_t net, uint32_t mask)
{
    if (mask == 0) {
        return ip == net;
    }
    return (ip & mask) == (net & mask);
}

// True if `ip` belongs to a non-blocked, currently authenticated client.
inline bool client_authorized(uint32_t ip)
{
    if (ip == 0) {
        return false;
    }
    if (!AuthState::instance().is_authenticated_ro(ip)) {
        return false;
    }
    uint8_t mac[6];
    if (ClientTracker::instance().macForIp(ip, mac) &&
        AdminAuth::instance().isBlocked(mac)) {
        return false;
    }
    return true;
}

// Release NAPT entry `ti` (mirror of lwIP's ip_napt_free()).
void napt_release_entry(NaptData *d, uint16_t ti)
{
    struct napt_table *t = &d->table[ti];
    if (ti == d->list) {
        d->list = t->next;
    }
    if (ti == d->list_last) {
        d->list_last = t->prev;
    }
    if (t->next != kNaptNoIdx) {
        d->table[t->next].prev = t->prev;
    }
    if (t->prev != kNaptNoIdx) {
        d->table[t->prev].next = t->next;
    }
    t->prev = kNaptNoIdx;
    t->next = d->free_head;
    d->free_head = ti;

    if (t->proto == kProtoTcp) {
        --d->nr_active_tcp;
    } else if (t->proto == kProtoUdp) {
        --d->nr_active_udp;
    } else if (t->proto == kProtoIcmp) {
        --d->nr_active_icmp;
    }
}

// Drop NAPT entries that are (a) owned by a client whose access lapsed or
// (b) expired by the same timeouts ip_napt_find() applies lazily: TCP 20 s
// for failed/FIN-closed flows and 30 min hard cap, UDP/ICMP 2 s. Without
// this, a revoked client's TCP entries could sit in the table for up to
// 30 minutes and starve the next authenticated client of slots.
void napt_sweep()
{
    NaptData *d = napt_data;
    if (!d || !d->table || d->napt_max == 0) {
        return;
    }
    const uint32_t now = millis();   // lwIP sys_now() == millis() on ESP8266
    s_last_sweep_ms = now;
    uint16_t i = d->list;
    uint16_t guard = d->napt_max;    // corrupt-list guard
    while (i != kNaptNoIdx && guard-- > 0) {
        struct napt_table *t = &d->table[i];
        const uint16_t next = t->next;
        const uint32_t idle = (uint32_t)(now - t->last);
        bool expired = false;
        if (t->proto == kProtoTcp) {
            const bool discon =
                ((t->finack1 && t->finack2) || !t->synack || t->rst);
            if ((discon &&
                 idle > (uint32_t)IP_NAPT_TIMEOUT_MS_TCP_DISCON) ||
                idle > (uint32_t)IP_NAPT_TIMEOUT_MS_TCP) {
                expired = true;
            }
        } else if (t->proto == kProtoUdp) {
            if (idle > (uint32_t)IP_NAPT_TIMEOUT_MS_UDP) {
                expired = true;
            }
        } else if (t->proto == kProtoIcmp) {
            if (idle > (uint32_t)IP_NAPT_TIMEOUT_MS_ICMP) {
                expired = true;
            }
        }
        if (expired || !client_authorized(t->src)) {
            napt_release_entry(d, i);
            ++s_purged_napt;
        }
        i = next;
    }
}

// Does the NAPT table already track this client flow (proto, src IP, raw
// source port/id)? Mirrors the lookup ip_napt_add() performs before it needs
// a free slot. Ports are compared in network byte order (raw header fields).
bool napt_has_flow(NaptData *d, uint8_t proto, uint32_t src, uint16_t sport)
{
    uint16_t i = d->list;
    uint16_t guard = d->napt_max;
    while (i != kNaptNoIdx && guard-- > 0) {
        const struct napt_table *t = &d->table[i];
        if (t->proto == proto && t->src == src && t->sport == sport) {
            return true;
        }
        i = t->next;
    }
    return false;
}

// Recycle one NAPT slot when the table is completely full. lwIP's
// ip_napt_add() has no eviction: it returns mport 0 when the free list is
// empty, the SYN goes out with source port 0, replies can never match, and
// every new TCP flow times out while DNS / already-open flows keep working
// ("package active + internet connected, but no site opens"). A phone easily
// holds more than 64 established/idle TCP flows over a long session.
//
// Victim choice, best tier first (oldest `last` within a tier):
//   tier 0: closed / never-established TCP flows (RST, FIN+FIN-ACK, no SYN-ACK)
//   tier 1: idle TCP flows (> 60 s without traffic) and any leftover UDP/ICMP
//   tier 2: everything else (recently active TCP flows) — least recently used
// Recycling an idle flow only makes that one old connection need a retry;
// every new connection gets a valid NAT port instead of failing forever.
void napt_evict_one(NaptData *d)
{
    uint16_t best = kNaptNoIdx;
    uint8_t best_tier = 0xFF;
    uint32_t best_last = 0;
    const uint32_t now = millis();
    uint16_t i = d->list;
    uint16_t guard = d->napt_max;
    while (i != kNaptNoIdx && guard-- > 0) {
        const struct napt_table *t = &d->table[i];
        uint8_t tier = 2;
        if (t->proto == kProtoTcp) {
            const bool closed = (t->rst != 0) ||
                                (t->finack1 && t->finack2) || !t->synack;
            const uint32_t idle = (uint32_t)(now - t->last);
            if (closed) {
                tier = 0;
            } else if (idle > 60000UL) {
                tier = 1;
            }
        } else {
            tier = 1;
        }
        if (best == kNaptNoIdx || tier < best_tier ||
            (tier == best_tier && (int32_t)(t->last - best_last) < 0)) {
            best = i;
            best_tier = tier;
            best_last = t->last;
        }
        i = t->next;
    }
    if (best != kNaptNoIdx) {
        napt_release_entry(d, best);
        ++s_evicted_napt;
    }
}

// Make sure ip_napt_add() will find a free slot for a new client flow.
// Called before the packet reaches ip4_input()/ip_napt_forward().
void napt_ensure_slot(uint8_t proto, uint32_t src, uint16_t sport)
{
    NaptData *d = napt_data;
    if (!d || !d->table || d->napt_max == 0) {
        return;
    }
    if (d->free_head != kNaptNoIdx) {
        return;   // a slot is already available
    }
    if (napt_has_flow(d, proto, src, sport)) {
        return;   // existing flow is refreshed in place, no new slot needed
    }
    // First give lwIP's own idle/dead expiry a chance to free something.
    napt_sweep();
    if (d->free_head != kNaptNoIdx) {
        return;
    }
    napt_evict_one(d);
}

// Find the hotspot client (network-order IP, 0 = none) whose NAPT mapping
// matches an inbound packet (remote server -> ESP STA IP). Read-only mirror
// of the lookup ip_napt_recv() performs for TCP / UDP / ICMP echo replies.
// All ports in napt_table are stored in network byte order (raw header
// fields), matching ip_napt_add()/ip_napt_find() in the lwIP patch.
uint32_t napt_reply_client(const struct ip_hdr *iphdr, uint16_t hlen,
                           uint16_t p_len)
{
    NaptData *d = napt_data;
    if (!d || !d->table || d->napt_max == 0) {
        return 0;
    }
    const uint8_t proto = IPH_PROTO(iphdr);
    uint16_t sport_nbo = 0;   // remote server port (network order)
    uint16_t dport_nbo = 0;   // NAT port on the ESP (network order)

    if (proto == kProtoTcp || proto == kProtoUdp) {
        if (p_len < (uint16_t)(hlen + 4)) {
            return 0;
        }
        const uint8_t *th = (const uint8_t *)iphdr + hlen;
        memcpy(&sport_nbo, th, 2);
        memcpy(&dport_nbo, th + 2, 2);
    } else if (proto == kProtoIcmp) {
        // Only ICMP echo replies are NAPT-translated (type 0, id at +4).
        if (p_len < (uint16_t)(hlen + 8)) {
            return 0;
        }
        const uint8_t *ic = (const uint8_t *)iphdr + hlen;
        if (ic[0] != 0) {
            return 0;
        }
        uint16_t id_nbo;
        memcpy(&id_nbo, ic + 4, 2);
        sport_nbo = id_nbo;
        dport_nbo = id_nbo;
    } else {
        return 0;
    }

    const uint32_t remote = iphdr->src.addr;
    uint16_t i = d->list;
    uint16_t guard = d->napt_max;
    while (i != kNaptNoIdx && guard-- > 0) {
        const struct napt_table *t = &d->table[i];
        if (t->proto == proto && t->dest == remote &&
            t->dport == sport_nbo && t->mport == dport_nbo) {
            return t->src;
        }
        i = t->next;
    }
    return 0;
}

// Does this client->uplink packet make lwIP allocate/recycle a NAPT entry?
// Mirrors the conditions in the framework's ip_napt_forward(): a pure TCP SYN
// from a source port >= 1024, any UDP packet from a source port >= 1024, or
// an ICMP echo request. On true, fills proto / raw source port (or echo id).
bool packet_needs_napt_slot(const struct ip_hdr *iphdr, uint16_t hlen,
                            uint16_t p_len, uint8_t &proto,
                            uint16_t &sport_nbo)
{
    proto = IPH_PROTO(iphdr);
    if (proto == kProtoTcp) {
        if (p_len < (uint16_t)(hlen + 20)) {
            return false;
        }
        const uint8_t *th = (const uint8_t *)iphdr + hlen;
        memcpy(&sport_nbo, th, 2);
        if (lwip_ntohs(sport_nbo) < 1024) {
            return false;
        }
        const uint8_t flags = th[13];
        return (flags & 0x12u) == 0x02u;   // SYN set, ACK clear
    }
    if (proto == kProtoUdp) {
        if (p_len < (uint16_t)(hlen + 8)) {
            return false;
        }
        const uint8_t *uh = (const uint8_t *)iphdr + hlen;
        memcpy(&sport_nbo, uh, 2);
        return lwip_ntohs(sport_nbo) >= 1024;
    }
    if (proto == kProtoIcmp) {
        if (p_len < (uint16_t)(hlen + 8)) {
            return false;
        }
        const uint8_t *ic = (const uint8_t *)iphdr + hlen;
        if (ic[0] != 8) {   // echo request only
            return false;
        }
        memcpy(&sport_nbo, ic + 4, 2);   // echo id (same key as lwIP)
        return true;
    }
    return false;
}

}  // namespace

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

namespace NetFilter {

bool shouldDrop(struct pbuf *p, struct netif *inp)
{
    // Let the real ip4_input() handle malformed short headers (it drops them).
    if (!p || !inp || p->len < 20) {
        return false;
    }
    const struct ip_hdr *iphdr = (const struct ip_hdr *)p->payload;
    if (IPH_V(iphdr) != 4) {
        return false;
    }
    const uint16_t hlen = (uint16_t)(IPH_HL(iphdr) * 4);
    if (hlen < 20 || hlen > p->len) {
        return false;
    }

    // Throttled housekeeping: purge dead / unauthorized NAPT entries.
    const uint32_t now = millis();
    if ((uint32_t)(now - s_last_sweep_ms) >= kSweepIntervalMs) {
        s_last_sweep_ms = now;
        napt_sweep();
    }

    // ---- SoftAP client -> uplink / uplink-bound ----------------------------
    // The AP netif is the one with NAPT enabled (and index SOFTAP_IF).
    if (inp->napt || inp->num == SOFTAP_IF) {
        const uint32_t src = iphdr->src.addr;
        const uint32_t dst = iphdr->dest.addr;
        const uint32_t ap_ip = netif_ip4_addr(inp)->addr;
        const uint32_t mask = netif_ip4_netmask(inp)->addr;

        ip4_addr_t dst_addr;
        dst_addr.addr = dst;

        // Stays on the hotspot LAN: AP subnet, limited broadcast (DHCP),
        // multicast (mDNS/SSDP) — always allowed, never routed to the uplink.
        if (dst == 0xFFFFFFFFu || ip4_addr_ismulticast(&dst_addr) ||
            in_subnet(dst, ap_ip, mask)) {
            return false;
        }
        // Off-subnet traffic: only authenticated, non-blocked clients pass.
        if (client_authorized(src)) {
            // Keep a free NAPT slot available before lwIP tries to create a
            // new translation entry for this flow (LRU recycle when full).
            uint8_t proto = 0;
            uint16_t sport_nbo = 0;
            if (packet_needs_napt_slot(iphdr, hlen, p->len, proto,
                                       sport_nbo)) {
                napt_ensure_slot(proto, src, sport_nbo);
            }
            return false;
        }
        ++s_drops_ap;
        return true;
    }

    // ---- Uplink (STA) -> ESP / hotspot LAN ----------------------------------
    const uint32_t dst = iphdr->dest.addr;

    // 1) Never forward uplink packets straight into the hotspot LAN. Replies
    //    to clients must arrive as NAPT replies addressed to the STA IP
    //    (checked below); a direct packet would bypass NAPT and the auth gate.
    for (struct netif *n = netif_list; n != nullptr; n = n->next) {
        if (n == inp || n->num != SOFTAP_IF) {
            continue;
        }
        const uint32_t ap_ip = netif_ip4_addr(n)->addr;
        const uint32_t mask = netif_ip4_netmask(n)->addr;
        if (ap_ip != 0 && in_subnet(dst, ap_ip, mask)) {
            ++s_drops_sta;
            return true;
        }
    }

    // 2) NAPT reply addressed to the ESP's STA IP: drop when it belongs to a
    //    client that is no longer authorized (expired / revoked / blocked),
    //    so an existing download or stream stops immediately at expiry.
    const uint32_t sta_ip = netif_ip4_addr(inp)->addr;
    if (sta_ip != 0 && dst == sta_ip) {
        const uint32_t client_ip = napt_reply_client(iphdr, hlen, p->len);
        if (client_ip != 0 && !client_authorized(client_ip)) {
            ++s_drops_sta;
            return true;
        }
    }
    return false;
}

uint32_t dropsAp()
{
    return s_drops_ap;
}

uint32_t dropsSta()
{
    return s_drops_sta;
}

uint32_t purgedNapt()
{
    return s_purged_napt;
}

uint32_t evictedNapt()
{
    return s_evicted_napt;
}

uint16_t naptUsed()
{
    NaptData *d = napt_data;
    if (!d || !d->table || d->napt_max == 0) {
        return 0;
    }
    uint16_t n = 0;
    uint16_t i = d->list;
    uint16_t guard = d->napt_max;
    while (i != kNaptNoIdx && guard-- > 0) {
        ++n;
        i = d->table[i].next;
    }
    return n;
}

}  // namespace NetFilter

// ---------------------------------------------------------------------------
// Linker wrap entry points
// ---------------------------------------------------------------------------
extern "C" {

err_t __real_ip4_input(struct pbuf *p, struct netif *inp);

err_t __wrap_ip4_input(struct pbuf *p, struct netif *inp)
{
    if (NetFilter::shouldDrop(p, inp)) {
        // ip4_input() owns (frees) the pbuf on every path — mirror that here.
        if (p) {
            pbuf_free(p);
        }
        return ERR_OK;
    }
    return __real_ip4_input(p, inp);
}

}  // extern "C"
