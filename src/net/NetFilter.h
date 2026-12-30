/*
 * ============================================================================
 * FAMHOTSPOT — NetFilter.h  (hard IP-layer enforcement)
 * ----------------------------------------------------------------------------
 * The DNS responder (DnsDhcpManager) is only a soft enforcement point: any
 * client that bypasses it (DoH / Private DNS, hard-coded or cached IPs,
 * apps that dial IP literals) would still reach the internet while AUTH=no.
 *
 * NetFilter closes that hole at the IP layer. Every ingress IPv4 packet enters
 * lwIP through ip4_input(); platformio.ini links with -Wl,--wrap=ip4_input so
 * the linker routes those calls to __wrap_ip4_input() (NetFilter.cpp), which
 * decides whether the packet may proceed before it reaches NAPT or the stack:
 *
 *   • From a SoftAP client, staying on the hotspot LAN (AP subnet, DHCP
 *     broadcast, multicast): always allowed -> portal/DNS/DHCP keep working.
 *   • From a SoftAP client, leaving the hotspot LAN (uplink/internet):
 *     allowed only when the client is authenticated (AuthState) and not on
 *     the admin MAC blocklist; otherwise the packet is dropped before NAPT,
 *     so it never consumes a NAPT translation slot.
 *   • From the uplink (STA interface): packets addressed directly into the
 *     hotspot LAN are dropped (replies must come back as NAPT replies), and
 *     NAPT replies are dropped when their client is no longer authorized
 *     (session expired/revoked/blocked) — so access stops immediately, not
 *     just for new connections. Stale NAPT entries of unauthorized clients
 *     are purged from the same path.
 *
 * Authenticated, non-blocked clients are not restricted in any way.
 * ============================================================================
 */

#pragma once

#include <stdint.h>

struct pbuf;
struct netif;

namespace NetFilter {

// Decide whether an ingress IPv4 packet must be dropped. Runs in the lwIP RX
// context (called by __wrap_ip4_input before __real_ip4_input).
bool shouldDrop(struct pbuf *p, struct netif *inp);

// Diagnostics counters (monotonic since boot).
uint32_t dropsAp();       // AP-client packets dropped (unauth/blocked uplink)
uint32_t dropsSta();      // uplink packets dropped (stale/direct-to-LAN)
uint32_t purgedNapt();    // stale NAPT entries purged for unauth clients
uint32_t evictedNapt();   // live NAPT entries recycled when the table was full
uint16_t naptUsed();      // entries currently in the NAPT table

}  // namespace NetFilter
