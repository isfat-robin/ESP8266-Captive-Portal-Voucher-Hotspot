/*
 * ============================================================================
 * FAMHOTSPOT — ClientTracker.cpp  (Phase 11)
 * ----------------------------------------------------------------------------
 * SDK walk pattern (must leak nothing):
 *   struct station_info *s = wifi_softap_get_station_info();
 *   STAILQ_FOREACH(...) { ... }
 *   wifi_softap_free_station_info();
 *
 * IP endianness (core 3.1.2 / lwIP 2): the SDK's station_info.ip.addr is
 * network byte order (BE) — the same convention as IPAddress's raw u32, and
 * what VoucherEngine::ipToString() expects. Store it AS-IS. (An earlier
 * revision byte-swapped it into "LE", which made every client show 0.0.0.0 /
 * garbage in the admin Clients list while the voucher list — fed by
 * remoteIP() — stayed correct.)
 * ============================================================================
 */

#include "pch.h"

#include <user_interface.h>   // wifi_softap_get_station_info / free
#include <queue.h>            // STAILQ_FOREACH
#include <LittleFS.h>

#include "net/ClientTracker.h"
#include "core/TimeManager.h"   // epoch for history timestamps
#include "business/VoucherEngine.h"  // epochNow() — NTP with boot fallback

#define CLIENT_POLL_MS 2000UL   // SDK poll throttle
#define NAME_PENDING_TTL_MS 20000UL  // parked early-poll names expire
#define CLIENT_HISTORY_PATH "/config/clients.json"

ClientTracker::ClientTracker()
    : m_last_poll_ms(0)
    , m_hist_count(0)
    , m_hist_head(0)
    , m_fs_ok(false)
    , m_hist_dirty(false)
{
    memset(m_table, 0, sizeof(m_table));
    memset(m_history, 0, sizeof(m_history));
    memset(m_pending, 0, sizeof(m_pending));
}

ClientTracker &ClientTracker::instance()
{
    static ClientTracker s_instance;
    return s_instance;
}

ClientRecord *ClientTracker::findOrCreate(const uint8_t mac[6])
{
    for (int i = 0; i < CLIENT_MAX_STATIONS; ++i) {
        if (m_table[i].valid && memcmp(m_table[i].mac, mac, 6) == 0) {
            return &m_table[i];
        }
    }
    for (int i = 0; i < CLIENT_MAX_STATIONS; ++i) {
        if (!m_table[i].valid) {
            memset(&m_table[i], 0, sizeof(ClientRecord));
            memcpy(m_table[i].mac, mac, 6);
            m_table[i].connected_ms = millis();
            m_table[i].valid = true;
            return &m_table[i];
        }
    }
    return nullptr; // table full
}

void ClientTracker::onStationConnected(const uint8_t mac[6])
{
    ClientRecord *r = findOrCreate(mac);
    if (r) {
        r->last_seen_ms = millis();
        Serial.printf("[CLIENT] track +: %02X:%02X:%02X:%02X:%02X:%02X\n",
                      mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
    recordHistory(mac);
}

// ---------------------------------------------------------------------------
// Bounded client history (architecture.md §4 — /config/clients.json)
// ---------------------------------------------------------------------------

void ClientTracker::begin()
{
    // History is best-effort: if LittleFS cannot be opened we simply run
    // without persistence (the live table still works). Do NOT treat a
    // transient open failure as a permanent error.
    m_fs_ok = LittleFS.exists(CLIENT_HISTORY_PATH);
    File f = LittleFS.open(CLIENT_HISTORY_PATH, "r");
    if (!f) {
        // Fresh device (no file yet) or FS hiccup — create on first connect.
        m_fs_ok = true;
        return;
    }
    m_hist_count = 0;
    m_hist_head = 0;
    char line[96];
    while (f.readBytesUntil('\n', line, sizeof(line) - 1) > 0) {
        line[sizeof(line) - 1] = '\0';
        // Line format: mac,first_epoch,last_epoch,count
        unsigned m0, m1, m2, m3, m4, m5;
        unsigned first, last, cnt;
        if (sscanf(line, "%02x:%02x:%02x:%02x:%02x:%02x,%u,%u,%u",
                   &m0, &m1, &m2, &m3, &m4, &m5, &first, &last, &cnt) == 9) {
            ClientHistoryEntry &e = m_history[m_hist_head];
            e.mac[0] = m0; e.mac[1] = m1; e.mac[2] = m2;
            e.mac[3] = m3; e.mac[4] = m4; e.mac[5] = m5;
            e.first_seen_epoch = first;
            e.last_seen_epoch = last;
            e.connect_count = cnt;
            m_hist_head = (m_hist_head + 1) % CLIENT_HISTORY_MAX;
            if (m_hist_count < CLIENT_HISTORY_MAX) {
                m_hist_count++;
            }
        }
    }
    f.close();
    Serial.printf("[CLIENT] history loaded: %u entries\n",
                  (unsigned)m_hist_count);
}

void ClientTracker::recordHistory(const uint8_t mac[6])
{
    const uint32_t now_epoch = VoucherEngine::epochNow();

    // Update an existing entry for this MAC, else append a new one.
    for (int i = 0; i < m_hist_count; ++i) {
        ClientHistoryEntry &e = m_history[i];
        if (memcmp(e.mac, mac, 6) == 0) {
            e.last_seen_epoch = now_epoch;
            e.connect_count++;
            m_hist_dirty = true;   // saved later from loop()
            return;
        }
    }
    if (m_hist_count < CLIENT_HISTORY_MAX) {
        // Table not full yet — append at the head.
        ClientHistoryEntry &e = m_history[m_hist_head];
        memset(&e, 0, sizeof(e));
        memcpy(e.mac, mac, 6);
        e.first_seen_epoch = now_epoch;
        e.last_seen_epoch = now_epoch;
        e.connect_count = 1;
        m_hist_head = (m_hist_head + 1) % CLIENT_HISTORY_MAX;
        m_hist_count++;
    } else {
        // Ring full — overwrite the oldest (head) slot.
        ClientHistoryEntry &e = m_history[m_hist_head];
        memset(&e, 0, sizeof(e));
        memcpy(e.mac, mac, 6);
        e.first_seen_epoch = now_epoch;
        e.last_seen_epoch = now_epoch;
        e.connect_count = 1;
        m_hist_head = (m_hist_head + 1) % CLIENT_HISTORY_MAX;
    }
    m_hist_dirty = true;   // saved later from loop()
}

// ---------------------------------------------------------------------------
// Deferred persistence — called from loop() (task context). The connect/
// disconnect callbacks only mark the ring dirty; the actual flash write
// happens here, where LittleFS is safe to use.
// ---------------------------------------------------------------------------

void ClientTracker::loop()
{
    maybeSaveHistory();
}

void ClientTracker::maybeSaveHistory()
{
    if (!m_hist_dirty) {
        return;
    }
    // Best-effort: a failed write just leaves the flag set for the next pass.
    m_hist_dirty = false;
    saveHistory();
}

bool ClientTracker::saveHistory() const
{
    if (!m_fs_ok) {
        return false;
    }
    // Atomic write: tmp -> remove old -> rename.
    const char *tmp = CLIENT_HISTORY_PATH ".tmp";
    File f = LittleFS.open(tmp, "w");
    if (!f) {
        return false;
    }
    // Plain line format — MUST match the sscanf() in begin():
    //   MAC,first_epoch,last_epoch,connect_count   (one record per line)
    // (An earlier revision wrapped this in JSON with quoted MACs, which the
    // line parser could not match — history silently never survived a reboot.)
    for (int i = 0; i < m_hist_count; ++i) {
        const ClientHistoryEntry &e = m_history[i];
        f.printf("%02X:%02X:%02X:%02X:%02X:%02X,%lu,%lu,%u\n",
                 e.mac[0], e.mac[1], e.mac[2], e.mac[3], e.mac[4], e.mac[5],
                 (unsigned long)e.first_seen_epoch,
                 (unsigned long)e.last_seen_epoch,
                 (unsigned)e.connect_count);
    }
    f.close();

    if (LittleFS.exists(CLIENT_HISTORY_PATH)) {
        LittleFS.remove(CLIENT_HISTORY_PATH);
    }
    if (!LittleFS.rename(tmp, CLIENT_HISTORY_PATH)) {
        LittleFS.remove(tmp);
        return false;
    }
    return true;
}

const ClientHistoryEntry *ClientTracker::historyAt(uint32_t index) const
{
    if (index >= m_hist_count) {
        return nullptr;
    }
    return &m_history[index];
}

static bool shouldReplaceName(const char *existing, const char *incoming);

void ClientTracker::applyPendingName(uint32_t ip, ClientRecord &r)
{
    if (ip == 0) {
        return;
    }
    const uint32_t now = millis();
    for (int i = 0; i < NAME_PENDING_MAX; ++i) {
        PendingName &p = m_pending[i];
        if (p.ip == ip && p.name[0] != '\0') {
            if ((uint32_t)(now - p.at_ms) <= NAME_PENDING_TTL_MS &&
                shouldReplaceName(r.name, p.name)) {
                snprintf(r.name, sizeof(r.name), "%s", p.name);
            }
            memset(&p, 0, sizeof(p));
        }
    }
}

void ClientTracker::clearPendingName(uint32_t ip)
{
    if (ip == 0) {
        return;
    }
    for (int i = 0; i < NAME_PENDING_MAX; ++i) {
        if (m_pending[i].ip == ip) {
            memset(&m_pending[i], 0, sizeof(m_pending[i]));
        }
    }
}

void ClientTracker::onStationDisconnected(const uint8_t mac[6])
{
    for (int i = 0; i < CLIENT_MAX_STATIONS; ++i) {
        if (m_table[i].valid && memcmp(m_table[i].mac, mac, 6) == 0) {
            clearPendingName(m_table[i].ip);
            memset(&m_table[i], 0, sizeof(ClientRecord));
            break;
        }
    }
    m_hist_dirty = true;   // persist counters later from loop() — no I/O here
}

void ClientTracker::refresh(bool force)
{
    const uint32_t now = millis();
    if (!force && (uint32_t)(now - m_last_poll_ms) < CLIENT_POLL_MS) {
        return;
    }
    m_last_poll_ms = now;

    // Drop parked names that were never matched to a station (e.g. the client
    // left before DHCP finished) so a future device that reuses the IP does
    // not inherit a stale name.
    for (int i = 0; i < NAME_PENDING_MAX; ++i) {
        if (m_pending[i].ip != 0 &&
            (uint32_t)(now - m_pending[i].at_ms) > NAME_PENDING_TTL_MS) {
            memset(&m_pending[i], 0, sizeof(PendingName));
        }
    }

    // Walk the SDK's station list. NOTE: the confusingly-named `bssid` field
    // in the SDK's station_info struct is the STATION's MAC address (the ESP
    // SDK reuses the field name). `ip` is network-byte-order — the same
    // representation the rest of the project uses ((uint32_t)IPAddress and
    // VoucherEngine::ipToString both expect BE), so store it as-is.
    struct station_info *sta = wifi_softap_get_station_info();
    while (sta != nullptr) {
        struct station_info *next = sta->next.stqe_next;

        const uint32_t ip = sta->ip.addr;   // network byte order — keep as-is

        // The station MAC is authoritative here — adopt it (or refresh an
        // event-created record for the same IP). A client that has not got a
        // DHCP lease yet reports ip==0; never overwrite a known IP with 0.
        ClientRecord *r = findOrCreate(sta->bssid);
        if (r) {
            if (ip != 0) {
                r->ip = ip;
                applyPendingName(ip, *r);
            }
            r->last_seen_ms = millis();
        }
        sta = next;
    }
    wifi_softap_free_station_info();
}

bool ClientTracker::ipForMac(const uint8_t mac[6], uint32_t &ip_out) const
{
    for (int i = 0; i < CLIENT_MAX_STATIONS; ++i) {
        if (m_table[i].valid && memcmp(m_table[i].mac, mac, 6) == 0 &&
            m_table[i].ip != 0) {
            ip_out = m_table[i].ip;
            return true;
        }
    }
    return false;
}

bool ClientTracker::isAssociated(const uint8_t mac[6]) const
{
    if (!mac) {
        return false;
    }
    for (int i = 0; i < CLIENT_MAX_STATIONS; ++i) {
        if (m_table[i].valid && memcmp(m_table[i].mac, mac, 6) == 0) {
            return true;
        }
    }
    return false;
}

bool ClientTracker::macForIp(uint32_t ip, uint8_t mac_out[6]) const
{
    if (ip == 0) {
        return false;
    }
    for (int i = 0; i < CLIENT_MAX_STATIONS; ++i) {
        if (m_table[i].valid && m_table[i].ip == ip) {
            memcpy(mac_out, m_table[i].mac, 6);
            return true;
        }
    }
    return false;
}

// Names that identify the OS/browser class rather than the actual device.
// A more specific name (model code / DHCP hostname / computer name) wins over
// these, whichever source arrives first. Plain string literals only.
static bool isGenericDeviceName(const char *n)
{
    if (!n || !n[0]) {
        return true;
    }
    return strcmp(n, "Android Phone") == 0 ||
           strcmp(n, "Android Tablet") == 0 ||
           strcmp(n, "Windows PC") == 0 ||
           strcmp(n, "Mac") == 0 ||
           strcmp(n, "Chromebook") == 0 ||
           strcmp(n, "Smart TV") == 0 ||
           strcmp(n, "PlayStation") == 0 ||
           strcmp(n, "Xbox") == 0 ||
           strcmp(n, "Linux PC") == 0 ||
           strcmp(n, "Apple Device") == 0 ||
           strcmp(n, "Web Browser") == 0 ||
           strcmp(n, "Unknown device") == 0;
}

static bool shouldReplaceName(const char *existing, const char *incoming)
{
    if (!existing || existing[0] == '\0') {
        return true;
    }
    if (strcmp(existing, incoming) == 0) {
        return false;
    }
    // Never downgrade a specific name to a generic OS/browser label.
    return !(isGenericDeviceName(incoming) && !isGenericDeviceName(existing));
}

static bool sanitizeDeviceName(const char *name, char out[CLIENT_NAME_MAX + 1])
{
    if (!name) {
        return false;
    }
    // Printable ASCII only, no JSON/HTML metacharacters, trim spaces, max
    // CLIENT_NAME_MAX chars.
    uint8_t n = 0;
    const char *p = name;
    while (*p && n < CLIENT_NAME_MAX) {
        const unsigned char c = (unsigned char)*p++;
        if (c < 0x20 || c > 0x7E) continue;
        if (c == '"' || c == '\\' || c == '<' || c == '>' || c == '&') continue;
        out[n++] = (char)c;
    }
    while (n > 0 && out[n - 1] == ' ') --n;
    uint8_t start = 0;
    while (start < n && out[start] == ' ') ++start;
    if (start > 0) {
        memmove(out, out + start, (size_t)(n - start));
        n = (uint8_t)(n - start);
    }
    out[n] = '\0';
    return n > 0;
}

bool ClientTracker::setNameForIp(uint32_t ip, const char *name)
{
    if (ip == 0 || !name) {
        return false;
    }
    char clean[CLIENT_NAME_MAX + 1];
    if (!sanitizeDeviceName(name, clean)) {
        return false;
    }
    for (int i = 0; i < CLIENT_MAX_STATIONS; ++i) {
        if (m_table[i].valid && m_table[i].ip == ip) {
            if (shouldReplaceName(m_table[i].name, clean)) {
                snprintf(m_table[i].name, sizeof(m_table[i].name), "%s", clean);
            }
            clearPendingName(ip);
            return true;
        }
    }
    // The station is associated but its IP has not been learned by refresh()
    // yet. Park the name briefly; refresh() applies it as soon as the IP is
    // copied into the record. Reuse the slot for this IP, a free slot, or the
    // oldest slot.
    int slot = -1;
    const uint32_t now = millis();
    for (int i = 0; i < NAME_PENDING_MAX; ++i) {
        if (m_pending[i].ip == ip) {
            slot = i;
            break;
        }
        if ((m_pending[i].ip == 0 ||
             (uint32_t)(now - m_pending[i].at_ms) > NAME_PENDING_TTL_MS) &&
            slot < 0) {
            slot = i;
        }
    }
    if (slot < 0) {
        slot = 0;
        for (int i = 1; i < NAME_PENDING_MAX; ++i) {
            if ((int32_t)(m_pending[i].at_ms - m_pending[slot].at_ms) < 0) {
                slot = i;
            }
        }
    }
    memset(&m_pending[slot], 0, sizeof(PendingName));
    m_pending[slot].ip = ip;
    m_pending[slot].at_ms = millis();
    snprintf(m_pending[slot].name, sizeof(m_pending[slot].name), "%s", clean);
    return true;
}

bool ClientTracker::setNameForMac(const uint8_t mac[6], const char *name)
{
    if (!mac || !name) {
        return false;
    }
    char clean[CLIENT_NAME_MAX + 1];
    if (!sanitizeDeviceName(name, clean)) {
        return false;
    }
    ClientRecord *r = findOrCreate(mac);
    if (!r) {
        return false;
    }
    if (shouldReplaceName(r->name, clean)) {
        snprintf(r->name, sizeof(r->name), "%s", clean);
    }
    // The DHCP hostname is authoritative; drop any parked early HTTP name for
    // this IP so it cannot overwrite the DHCP result on the next refresh.
    if (r->ip != 0) {
        clearPendingName(r->ip);
    }
    return true;
}

const ClientRecord *ClientTracker::entryAt(uint32_t index) const
{
    if (index >= CLIENT_MAX_STATIONS || !m_table[index].valid) {
        return nullptr;
    }
    return &m_table[index];
}

uint32_t ClientTracker::count() const
{
    uint32_t n = 0;
    for (int i = 0; i < CLIENT_MAX_STATIONS; ++i) {
        if (m_table[i].valid) {
            ++n;
        }
    }
    return n;
}