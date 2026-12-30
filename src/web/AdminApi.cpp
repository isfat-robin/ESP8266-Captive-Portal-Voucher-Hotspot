/*
 * ============================================================================
 * FAMHOTSPOT — AdminApi.cpp  (Phases 10+11)
 * ----------------------------------------------------------------------------
 * Manual JSON everywhere (no ArduinoJson). Request bodies arrive through the
 * onBody callback: POST /admin/api/packages is collected into a transient
 * heap buffer (max 8 KB), while POST /admin/api/restore is decoded straight
 * into /config/&lt;name&gt;.json.tmp files with bounded memory (see
 * restoreFeed()) so backups of any size restore without buffering the whole
 * body.
 * ============================================================================
 */

#include "pch.h"
#include <LittleFS.h>
#include <ESP8266WiFi.h>

#include "web/AdminApi.h"
#include "web/WebPortal.h"
#include "auth/AdminAuth.h"
#include "auth/AuthState.h"
#include "business/PackageManager.h"
#include "business/VoucherEngine.h"
#include "business/PaymentManager.h"
#include "business/PortalManager.h"
#include "sys/SessionManager.h"
#include "sys/SystemMonitor.h"
#include "net/ClientTracker.h"
#include "net/DnsDhcpManager.h"
#include "net/NetworkManager.h"
#include "net/NetFilter.h"
#include "core/Config.h"
#include "core/MacUtil.h"
#include "core/TimeManager.h"
#include "sys/Logger.h"
#include "web/WebUtil.h"
#include <lwip/napt.h>
#include <user_interface.h>
#include <time.h>
#include <sys/time.h>

// Max buffered body for POST /admin/api/packages. 8 packages with long
// UTF-8/Bengali text (or \uXXXX escapes) fit comfortably under 4 KB (the
// text fields themselves are limited to 31+39+63 bytes per package), while
// keeping the transient heap allocation small enough for the ESP8266.
#define ADMIN_BODY_MAX 4096

// Shared body-collection buffer for the packages-replace endpoint (JSON body).
// Allocated on the heap only while the body is arriving and freed when the
// handler finishes — a permanent 8 KB BSS buffer would not fit. Restore does
// not use this buffer (it streams to LittleFS).
static char *s_restore_body = nullptr;
static bool s_body_too_large = false;

static void adminBodyCollect(AsyncWebServerRequest *request, uint8_t *data,
                             size_t len, size_t index, size_t total)
{
    (void)request;
    if (index == 0) {
        s_body_too_large = false;
        if (total == 0 || total > ADMIN_BODY_MAX) {
            s_body_too_large = (total > ADMIN_BODY_MAX);
            if (s_restore_body) {
                free(s_restore_body);
                s_restore_body = nullptr;
            }
            return;   // too large — handler replies 413/400
        }
        if (s_restore_body) {
            free(s_restore_body);
        }
        // Allocate exactly what the body needs (+1 for the NUL) instead of a
        // fixed block — frees heap for typical small bodies.
        s_restore_body = (char *)calloc(1, total + 1);
        if (!s_restore_body) {
            return;
        }
    }
    if (!s_restore_body) {
        return;
    }
    if (index + len <= total) {
        memcpy(s_restore_body + index, data, len);
    }
}

// Frees a transient heap block when the enclosing scope exits.
struct HeapGuard {
    void *p;
    explicit HeapGuard(void *ptr) : p(ptr) {}
    ~HeapGuard() { if (p) free(p); }
    HeapGuard(const HeapGuard &) = delete;
    HeapGuard &operator=(const HeapGuard &) = delete;
};

static void adminFreeBody()
{
    if (s_restore_body) {
        free(s_restore_body);
        s_restore_body = nullptr;
    }
}

// Frees the transient JSON body when the handler returns (all return paths).
struct AdminBodyGuard {
    ~AdminBodyGuard() { adminFreeBody(); }
};

// ---------------------------------------------------------------------------
// Streaming restore for POST /admin/api/restore.
//
// A backup of the default device is already > 2 KB, and a full voucher
// table backup is tens of KB, so buffering the whole body is not an option. The body
// is parsed incrementally while it arrives (onRequestBody runs before the
// route handler): every top-level "key":"<escaped content>" pair whose key
// maps to a config file is decoded straight into /config/<file>.tmp. The
// handler then renames the completed tmp files over the real ones and reboots.
// ---------------------------------------------------------------------------

struct RestoreFileDef {
    const char *key;
    const char *path;
    const char *tmp;
};

static const RestoreFileDef kRestoreFiles[] = {
    { "network",  "/config/network.json",  "/config/network.json.tmp"  },
    { "packages", "/config/packages.json", "/config/packages.json.tmp" },
    { "vouchers", "/config/vouchers.json", "/config/vouchers.json.tmp" },
    { "payments", "/config/payments.json", "/config/payments.json.tmp" },
    { "portal",   "/config/portal.json",   "/config/portal.json.tmp"   },
    { "admin",    "/config/admin.json",    "/config/admin.json.tmp"    },
    { "free_trials", "/config/free_trials.json", "/config/free_trials.json.tmp" },
};
static const int kRestoreFileCount =
    (int)(sizeof(kRestoreFiles) / sizeof(kRestoreFiles[0]));

#define RESTORE_SECTION_MAX 131072UL   // per-file decoded cap (128 KB)

enum RestoreParseState : uint8_t {
    RS_SCAN = 0,      // between top-level tokens, looking for a key
    RS_KEY,           // inside a "key"
    RS_COLON,         // after key, expecting ':'
    RS_VAL_OPEN,      // after ':', expecting '"' (string) or a scalar
    RS_VAL,           // inside a string value
    RS_VAL_ESC,       // after '\' inside a string value
    RS_SKIP,          // skipping a non-string scalar (true/false/number)
};

struct RestoreState {
    uint8_t  state;
    char     key[20];
    uint8_t  klen;
    int8_t   target;        // index in kRestoreFiles, or -1 (ignored value)
    File     f;
    uint32_t written;       // decoded bytes accepted for this section
    bool     overflow;
    char     out[128];
    uint8_t  out_len;
    uint32_t ok_mask;       // bit i set once section i arrived completely
};

static RestoreState s_rest;

static void restoreReset()
{
    if (s_rest.f) {
        s_rest.f.close();
    }
    s_rest.f = File();
    for (int i = 0; i < kRestoreFileCount; ++i) {
        if (LittleFS.exists(kRestoreFiles[i].tmp)) {
            LittleFS.remove(kRestoreFiles[i].tmp);
        }
    }
    s_rest.state = RS_SCAN;
    s_rest.key[0] = '\0';
    s_rest.klen = 0;
    s_rest.target = -1;
    s_rest.written = 0;
    s_rest.overflow = false;
    s_rest.out_len = 0;
    s_rest.ok_mask = 0;
}

static int8_t restoreFindKey(const char *key)
{
    for (int i = 0; i < kRestoreFileCount; ++i) {
        if (strcmp(key, kRestoreFiles[i].key) == 0) {
            return (int8_t)i;
        }
    }
    return -1;
}

static void restoreFlush()
{
    if (s_rest.f && s_rest.out_len > 0) {
        s_rest.f.write((const uint8_t *)s_rest.out, s_rest.out_len);
        s_rest.out_len = 0;
    }
}

static void restorePut(char c)
{
    if (!s_rest.f || s_rest.overflow) {
        return;
    }
    if (s_rest.written >= RESTORE_SECTION_MAX) {
        s_rest.overflow = true;
        s_rest.out_len = 0;
        return;
    }
    s_rest.out[s_rest.out_len++] = c;
    ++s_rest.written;
    if (s_rest.out_len >= sizeof(s_rest.out)) {
        restoreFlush();
    }
}

// Close the current string value. `completed` is true when the closing quote
// was seen. On success the section's tmp file is kept and its bit is set.
static void restoreCloseValue(bool completed)
{
    if (s_rest.f) {
        restoreFlush();
        s_rest.f.close();
    }
    const int8_t t = s_rest.target;
    if (t >= 0) {
        if (completed && !s_rest.overflow) {
            s_rest.ok_mask |= (1UL << t);
        } else {
            s_rest.ok_mask &= ~(1UL << t);
            LittleFS.remove(kRestoreFiles[t].tmp);
        }
    }
    s_rest.target = -1;
    s_rest.written = 0;
    s_rest.overflow = false;
    s_rest.out_len = 0;
}

static void restoreFeed(const uint8_t *data, size_t len, size_t index)
{
    if (index == 0) {
        restoreReset();
    }
    for (size_t i = 0; i < len; ++i) {
        const char c = (char)data[i];
        switch (s_rest.state) {
            case RS_SCAN:
                if (c == '"') {
                    s_rest.klen = 0;
                    s_rest.state = RS_KEY;
                }
                break;
            case RS_KEY:
                if (c == '"') {
                    s_rest.key[s_rest.klen] = '\0';
                    s_rest.state = RS_COLON;
                } else if (s_rest.klen < sizeof(s_rest.key) - 1) {
                    s_rest.key[s_rest.klen++] = c;
                } else {
                    s_rest.state = RS_SCAN;   // overlong key — ignore
                }
                break;
            case RS_COLON:
                if (c == ':') {
                    s_rest.state = RS_VAL_OPEN;
                } else if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
                    s_rest.state = RS_SCAN;
                }
                break;
            case RS_VAL_OPEN:
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    break;
                }
                if (c == '"') {
                    const int8_t t = restoreFindKey(s_rest.key);
                    s_rest.target = -1;
                    s_rest.written = 0;
                    s_rest.overflow = false;
                    s_rest.out_len = 0;
                    if (t >= 0) {
                        const RestoreFileDef &d = kRestoreFiles[t];
                        if (LittleFS.exists(d.tmp)) {
                            LittleFS.remove(d.tmp);
                        }
                        s_rest.f = LittleFS.open(d.tmp, "w");
                        if (s_rest.f) {
                            s_rest.target = t;
                        }
                    }
                    s_rest.state = RS_VAL;
                } else {
                    s_rest.state = RS_SKIP;
                }
                break;
            case RS_SKIP:
                if (c == ',' || c == '}') {
                    s_rest.state = RS_SCAN;
                }
                break;
            case RS_VAL:
                if (c == '"') {
                    restoreCloseValue(true);
                    s_rest.state = RS_SCAN;
                } else if (c == '\\') {
                    s_rest.state = RS_VAL_ESC;
                } else {
                    restorePut(c);
                }
                break;
            case RS_VAL_ESC: {
                char dec = c;
                if (c == 'n') dec = '\n';
                else if (c == 'r') dec = '\r';
                else if (c == 't') dec = '\t';
                restorePut(dec);
                s_rest.state = RS_VAL;
                break;
            }
            default:
                s_rest.state = RS_SCAN;
                break;
        }
    }
}

// Close a value still open when the request body is complete (or the request
// is rejected); an unfinished section is discarded.
static void restoreFinishOpen()
{
    if (s_rest.state == RS_VAL || s_rest.state == RS_VAL_ESC) {
        restoreCloseValue(false);
        s_rest.state = RS_SCAN;
    }
}

// ---------------------------------------------------------------------------
// Helpers (shared with WebPortal.cpp — kept file-local to avoid header churn)
// ---------------------------------------------------------------------------

// Wi-Fi credentials must be printable ASCII (no control chars/newlines) so
// the line-based network.json stays well-formed and the stored SSID/PSK can
// never pick up flash garbage.
static bool wifiCredOk(const String &s, bool allow_empty)
{
    if (s.length() == 0) return allow_empty;
    for (size_t i = 0; i < s.length(); ++i) {
        const unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

static void json_escape(const char *src, char *dst, size_t dst_sz)
{
    size_t o = 0;
    for (size_t i = 0; src[i] != '\0' && o + 6 < dst_sz; ++i) {
        char c = src[i];
        switch (c) {
            case '"':  dst[o++] = '\\'; dst[o++] = '"';  break;
            case '\\': dst[o++] = '\\'; dst[o++] = '\\'; break;
            case '\n': dst[o++] = '\\'; dst[o++] = 'n';  break;
            case '\r': dst[o++] = '\\'; dst[o++] = 'r';  break;
            case '\t': dst[o++] = '\\'; dst[o++] = 't';  break;
            default:
                if ((unsigned char)c < 0x20) {
                    o += (size_t)snprintf(dst + o, dst_sz - o, "\\u%04x", c);
                } else {
                    dst[o++] = c;
                }
        }
    }
    dst[o] = '\0';
}

// ---------------------------------------------------------------------------
// Heap-safe chunked JSON responses.
// ---------------------------------------------------------------------------
// Large/repeated bodies (status, clients, vouchers, …) are streamed with
// sendChunked() instead of being buffered whole in the static BSS or in one
// big one-shot heap allocation. Two building blocks:
//   • ChunkedJson  — growable heap buffer built with printf-style appends,
//                    handed to the response as a shared_ptr (freed when the
//                    response finishes or the connection drops).
//   • JsonStream   - item-by-item generator for large lists (150 vouchers,
//                    clients): only one small fragment lives in RAM at once.
// ---------------------------------------------------------------------------

#include <memory>
#include <stdarg.h>

struct ChunkedJson {
    char  *buf;
    size_t len;
    size_t cap;
    bool   oom;

    ChunkedJson() : buf(nullptr), len(0), cap(0), oom(false) {}
    ~ChunkedJson() { if (buf) free(buf); }

    // Start with a single 1280-byte block (covers the status/dashboard JSON
    // without any realloc) and grow in small exact steps. Doubling from 1 KB
    // to 2 KB needed a transient 3 KB during realloc, which fails when a WPA2
    // SoftAP leaves only ~3.3 KB of free heap.
    bool reserve(size_t want) {
        if (want <= cap) return true;
        size_t ncap = cap ? cap : 1280;
        if (ncap < want) ncap = want + 64;
        char *nb = (char *)realloc(buf, ncap);
        if (!nb) {
            oom = true;
            return false;
        }
        buf = nb;
        cap = ncap;
        return true;
    }

    // NOTE: formatted output can be larger than the small scratch buffer
    // (e.g. the status JSON appends ~700 bytes in one call). The short path
    // formats into a small stack scratch; anything larger is formatted by a
    // second vsnprintf straight into the (reserved) heap buffer — never
    // truncate, and keep the stack scratch small (128 B, not 512 B: appendf
    // runs on the 4 KB cont stack inside every streamed JSON response).
    void appendf(const char *fmt, ...) {
        char tmp[128];
        va_list ap;
        va_start(ap, fmt);
        va_list ap2;
        va_copy(ap2, ap);
        int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
        va_end(ap);
        if (n < 0) {
            va_end(ap2);
            return;
        }
        if (!reserve(len + (size_t)n + 1)) {
            va_end(ap2);
            return;
        }
        if ((size_t)n < sizeof(tmp)) {
            memcpy(buf + len, tmp, (size_t)n);
        } else {
            vsnprintf(buf + len, cap - len, fmt, ap2);
        }
        va_end(ap2);
        len += (size_t)n;
        buf[len] = '\0';
    }

    // Same as appendf() but the format string lives in flash (PROGMEM) via
    // PSTR(...). Keeps long JSON response templates out of DRAM; %s/%u/...
    // arguments are still ordinary RAM values.
    void appendfP(const char *fmtP, ...) {
        char tmp[128];
        va_list ap;
        va_start(ap, fmtP);
        va_list ap2;
        va_copy(ap2, ap);
        int n = vsnprintf_P(tmp, sizeof(tmp), fmtP, ap);
        va_end(ap);
        if (n < 0) {
            va_end(ap2);
            return;
        }
        if (!reserve(len + (size_t)n + 1)) {
            va_end(ap2);
            return;
        }
        if ((size_t)n < sizeof(tmp)) {
            memcpy(buf + len, tmp, (size_t)n);
        } else {
            vsnprintf_P(buf + len, cap - len, fmtP, ap2);
        }
        va_end(ap2);
        len += (size_t)n;
        buf[len] = '\0';
    }

    void send(AsyncWebServerRequest *request) {
        if (!buf || oom) {
            if (buf) {
                free(buf);
                buf = nullptr;
            }
            if (ESP.getFreeHeap() < 1600) {
                request->abort();
            } else {
                request->send(500, "application/json",
                              "{\"ok\":false,\"error\":\"low memory\"}");
            }
            return;
        }
        const size_t total = len;
        // Send the buffer through LeanBufferResponse: ownership moves to the
        // response, no String copy, no 1072 B chunk-stream scratch buffer.
        char *owned = buf;
        buf = nullptr;
        sendOwnedBuffer(request, 200, "application/json", owned, total);
    }
};

struct JsonStream : LeanChunkSource {
    String pending;
    size_t pending_pos = 0;
    bool   finished = false;

    virtual ~JsonStream() {}
    virtual bool addMore() = 0;   // append next fragment; false = no more

    size_t fill(uint8_t *out, size_t maxLen) override {
        // Never return 0 bytes mid-stream: AsyncTCP treats a 0-byte chunk as
        // end-of-response. If addMore() yields an empty fragment (e.g. a file
        // chunk made only of control chars), ask it again.
        while (pending_pos >= pending.length()) {
            if (finished) {
                return 0;
            }
            pending = "";
            pending_pos = 0;
            if (!addMore()) {
                finished = true;
                return 0;
            }
        }
        const size_t avail = pending.length() - pending_pos;
        size_t n = (avail < maxLen) ? avail : maxLen;
        if (n == 0) {
            return 0;
        }
        memcpy(out, pending.c_str() + pending_pos, n);
        pending_pos += n;
        return n;
    }
};

static void sendJsonStream(AsyncWebServerRequest *request,
                           const std::shared_ptr<JsonStream> &stream)
{
    sendLeanChunked(request, "application/json", stream);
}

// Extract the famadmin cookie value into out. Returns false when absent.
static bool getAdminToken(AsyncWebServerRequest *request, char *out, size_t out_sz)
{
    const AsyncWebHeader *h = request->getHeader("Cookie");
    if (!h) {
        return false;
    }
    const String &cookies = h->value();
    const int pos = cookies.indexOf("famadmin=");
    if (pos < 0) {
        return false;
    }
    int start = pos + 9;
    int end = cookies.indexOf(';', start);
    if (end < 0) {
        end = cookies.length();
    }
    String token = cookies.substring(start, end);
    token.trim();
    if (token.length() == 0 || token.length() >= out_sz) {
        return false;
    }
    token.toCharArray(out, out_sz);
    return true;
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

AdminApi::AdminApi()
    : m_reboot_at(0)
    , m_reset_at(0)
    , m_ap_toggle_at(0)
    , m_ap_toggle_on(true)
    , m_sta_apply_at(0)
    , m_ap_recovery_at(0)
    , m_scan_state(SCAN_IDLE)
    , m_scan_recs(nullptr)
    , m_scan_count(0)
    , m_scan_expire_at(0)
    , m_scan_started_at(0)
    , m_scan_retries(0)
    , m_nettest_state(NETTEST_IDLE)
    , m_nettest_begun(false)
    , m_nettest_ok(false)
    , m_nettest_auto_on(false)
    , m_nettest_at(0)
    , m_nettest_waited_ms(0)
    , m_nettest_status(0)
{
    m_nettest_ssid[0] = '\0';
    m_nettest_psk[0] = '\0';
}

static Config &netCfg();

void AdminApi::freeScanRecs()
{
    if (m_scan_recs) {
        free(m_scan_recs);
        m_scan_recs = nullptr;
    }
    m_scan_count = 0;
    m_scan_expire_at = 0;
}

AdminApi &AdminApi::instance()
{
    static AdminApi s_instance;
    return s_instance;
}

// Remove every file under /config (known files, .bak, .tmp and any other file
// left by older firmware). Runs from poll() in the main loop context right
// before the factory-reset restart, so the HTTP response is already flushed
// and nothing can re-create a config file between the wipe and the reboot.
// Returns the number of directory entries still left after the sweep.
static uint16_t adminWipeConfigDir(uint16_t *removed_out, uint16_t *failed_out)
{
    // Known fixed paths (safety net; built on the stack from compact name
    // tables so the 28 full paths do not sit in DRAM as separate literals).
    static const char kBase[] =
        "network\0packages\0vouchers\0payments\0portal\0"
        "admin\0admin_sessions\0sessions\0clients\0free_trials";
    static const char kSuffix[] = "\0.bak\0.tmp";
    uint16_t removed = 0;
    uint16_t failed = 0;
    for (size_t b = 0; b < sizeof(kBase) - 1; ) {
        const char *base = kBase + b;
        b += strlen(base) + 1;
        for (size_t s = 0; s < sizeof(kSuffix) - 1; ) {
            const char *suf = kSuffix + s;
            s += strlen(suf) + 1;
            char path[40];
            snprintf(path, sizeof(path), "/config/%s.json%s", base, suf);
            if (LittleFS.exists(path)) {
                if (LittleFS.remove(path)) {
                    ++removed;
                } else {
                    ++failed;
                }
            }
        }
    }
    // Sweep repeatedly: some LittleFS iterator implementations skip entries
    // when a file is removed mid-scan, so a few passes catch stragglers.
    for (uint8_t pass = 0; pass < 4; ++pass) {
        uint16_t seen = 0;
        Dir dir = LittleFS.openDir("/config");
        while (dir.next()) {
            ++seen;
            const String frac = dir.fileName();
            const String full = frac.startsWith("/") ? frac
                                                       : String("/config/") + frac;
            if (LittleFS.remove(full.c_str())) {
                ++removed;
            } else {
                ++failed;
            }
        }
        if (seen == 0) break;
    }
    uint16_t remaining = 0;
    {
        Dir chk = LittleFS.openDir("/config");
        while (chk.next()) {
            ++remaining;
        }
    }
    if (removed_out) *removed_out = removed;
    if (failed_out) *failed_out = failed;
    return remaining;
}

void AdminApi::poll()
{
    if (m_reset_at != 0 &&
        (int32_t)(millis() - m_reset_at) >= 0) {
        m_reset_at = 0;
        uint16_t removed = 0;
        uint16_t failed = 0;
        const uint16_t remaining = adminWipeConfigDir(&removed, &failed);
        Serial.printf("[ADMIN] factory reset — removed %u config file(s), "
                      "failed %u, remaining %u — restarting now\n",
                      (unsigned)removed, (unsigned)failed, (unsigned)remaining);
        ESP.restart();
    }
    if (m_reboot_at != 0 &&
        (int32_t)(millis() - m_reboot_at) >= 0) {
        m_reboot_at = 0;
        Serial.println(F("[ADMIN] deferred reboot — restarting now"));
        ESP.restart();
    }
    if (m_ap_toggle_at != 0 &&
        (int32_t)(millis() - m_ap_toggle_at) >= 0) {
        m_ap_toggle_at = 0;
        NetworkManager &nm = NetworkManager::instance();
        if (m_ap_toggle_on) {
            Serial.println(F("[ADMIN] deferred hotspot apply (start/restart)"));
            if (!nm.applyHotspotEnabled(true, true)) {
                Serial.println(F("[ADMIN] hotspot apply FAILED"));
            }
        } else if (nm.hotspot_enabled() || nm.is_ap_running()) {
            Serial.println(F("[ADMIN] deferred hotspot stop"));
            nm.applyHotspotEnabled(false);
            // Lockout guard: if there is no upstream uplink the SoftAP is the
            // only management path — bring it back after 30 s.
            if (!nm.is_sta_connected()) {
                m_ap_recovery_at = millis() + 30000UL;
                if (m_ap_recovery_at == 0) m_ap_recovery_at = 1;
            }
        }
    }
    if (m_sta_apply_at != 0 &&
        (int32_t)(millis() - m_sta_apply_at) >= 0) {
        m_sta_apply_at = 0;
        NetworkManager &nm = NetworkManager::instance();
        if (strlen(netCfg().settings.sta_ssid) > 0) {
            Serial.println(F("[ADMIN] deferred STA reconnect (static/DHCP apply)"));
            nm.set_sta_static(netCfg().settings.sta_static,
                              netCfg().settings.sta_ip,
                              netCfg().settings.sta_gw,
                              netCfg().settings.sta_mask,
                              netCfg().settings.sta_dns);
            nm.reconnectNow();
        }
    }
    if (m_ap_recovery_at != 0 &&
        (int32_t)(millis() - m_ap_recovery_at) >= 0) {
        m_ap_recovery_at = 0;
        NetworkManager &nm = NetworkManager::instance();
        if (!nm.hotspot_enabled() && !nm.is_ap_running() &&
            !nm.is_sta_connected()) {
            Serial.println(F("[ADMIN] hotspot-disabled lockout guard: "
                             "re-enabling SoftAP (runtime only)"));
            nm.applyHotspotEnabled(true);
        }
    }
    pollScan();
    pollNetTest();
}

void AdminApi::collectBody(AsyncWebServerRequest *request, uint8_t *data,
                           size_t len, size_t index, size_t total)
{
    // Only the JSON-body admin endpoints need collection; anything else is
    // discarded. Exact path (allowing one trailing slash) — no allocation.
    if (request->method() != HTTP_POST) {
        return;
    }
    const String &u = request->url();
    const size_t ul = u.length();
    const bool pk = (ul == 19 || ul == 20) && memcmp(u.c_str(), "/admin/api/packages", 19) == 0 && (ul == 19 || u.charAt(19) == '/');
    const bool rs = (ul == 18 || ul == 19) && memcmp(u.c_str(), "/admin/api/restore", 18) == 0 && (ul == 18 || u.charAt(18) == '/');
    if (!pk && !rs) {
        return;
    }
    if (pk) {
        adminBodyCollect(request, data, len, index, total);
    } else {
        restoreFeed(data, len, index);   // streams into /config/*.tmp
    }
}

// Exact path match that tolerates one trailing slash (e.g. "/admin/" ==
// "/admin"). Avoids allocating a trimmed String on every request.
static bool adminPathIs(const String &u, const char *lit)
{
    size_t ul = u.length();
    if (ul > 1 && u.charAt(ul - 1) == '/') {
        --ul;
    }
    const size_t ll = strlen(lit);
    return ul == ll && memcmp(u.c_str(), lit, ll) == 0;
}

// Same as adminPathIs() but the expected path lives in flash (PROGMEM) so the
// ~800 B of route path literals do not consume DRAM.
static bool adminPathIsFlash(const String &u, PGM_P lit)
{
    size_t ul = u.length();
    if (ul > 1 && u.charAt(ul - 1) == '/') {
        --ul;
    }
    const char *uc = u.c_str();
    for (size_t i = 0; i < ul; ++i) {
        const char c = (char)pgm_read_byte(lit + i);
        if (c == '\0' || uc[i] != c) {
            return false;
        }
    }
    return (char)pgm_read_byte(lit + ul) == '\0';
}

// Route dispatch table (path, method, handler). All HTTP routing goes through
// WebPortal's single catch-all handler — registering ~36 separate
// AsyncCallbackWebHandler objects on the heap cost several KB of RAM.
// Route paths are kept in flash (PROGMEM) to save DRAM.
struct AdminRoute {
    PGM_P path;
    WebRequestMethod method;
    void (AdminApi::*fn)(AsyncWebServerRequest *);
};

#define ADMIN_ROUTE_LIST(X) \
    X(r_login,        "/admin/api/login",             HTTP_POST,   handleLogin) \
    X(r_logout,       "/admin/api/logout",            HTTP_POST,   handleLogout) \
    X(r_status,       "/admin/api/status",            HTTP_GET,    handleStatus) \
    X(r_clients,      "/admin/api/clients",           HTTP_GET,    handleClients) \
    X(r_sessions,     "/admin/api/sessions",          HTTP_GET,    handleSessionsGet) \
    X(r_sess_term,    "/admin/api/sessions/terminate",HTTP_POST,   handleSessionTerminate) \
    X(r_client_auth,  "/admin/api/clients/authorize", HTTP_POST,   handleClientAuthorize) \
    X(r_vouchers_g,   "/admin/api/vouchers",          HTTP_GET,    handleVoucherList) \
    X(r_vouchers_p,   "/admin/api/vouchers",          HTTP_POST,   handleVoucherCreate) \
    X(r_vouchers_d,   "/admin/api/vouchers",          HTTP_DELETE, handleVoucherDelete) \
    X(r_vouchers_pa,  "/admin/api/vouchers",          HTTP_PATCH,  handleVoucherPatch) \
    X(r_pkgs_g,       "/admin/api/packages",          HTTP_GET,    handlePackagesGet) \
    X(r_pkgs_p,       "/admin/api/packages",          HTTP_POST,   handlePackagesSet) \
    X(r_pay_g,        "/admin/api/payment",           HTTP_GET,    handlePaymentGet) \
    X(r_pay_p,        "/admin/api/payment",           HTTP_POST,   handlePaymentSet) \
    X(r_portal_g,     "/admin/api/portal",            HTTP_GET,    handlePortalGet) \
    X(r_portal_p,     "/admin/api/portal",            HTTP_POST,   handlePortalSet) \
    X(r_set_g,        "/admin/api/settings",          HTTP_GET,    handleSettingsGet) \
    X(r_set_p,        "/admin/api/settings",          HTTP_POST,   handleSettingsSet) \
    X(r_storage_g,    "/admin/api/storage",           HTTP_GET,    handleStorage) \
    X(r_storage_p,    "/admin/api/storage",           HTTP_POST,   handleStorageAction) \
    X(r_reboot,       "/admin/api/system/reboot",     HTTP_POST,   handleSystemReboot) \
    X(r_reset,        "/admin/api/system/reset",      HTTP_POST,   handleSystemReset) \
    X(r_blocked_g,    "/admin/api/blocked",           HTTP_GET,    handleBlockedGet) \
    X(r_blocked_p,    "/admin/api/blocked",           HTTP_POST,   handleBlockedSet) \
    X(r_report,       "/admin/api/report",            HTTP_GET,    handleReport) \
    X(r_password,     "/admin/api/password",          HTTP_POST,   handlePassword) \
    X(r_backup,       "/admin/api/backup",            HTTP_GET,    handleBackup) \
    X(r_restore,      "/admin/api/restore",           HTTP_POST,   handleRestore) \
    X(r_net_status,   "/admin/api/network/status",    HTTP_GET,    handleNetworkStatus) \
    X(r_wifi_scan,    "/admin/api/wifi-scan",         HTTP_GET,    handleNetworkScan) \
    X(r_net_test_g,   "/admin/api/network/test",      HTTP_GET,    handleNetworkTestStatus) \
    X(r_net_test_p,   "/admin/api/network/test",      HTTP_POST,   handleNetworkTest) \
    X(r_net_save,     "/admin/api/network/save",      HTTP_POST,   handleNetworkSave) \
    X(r_hotspot_chg,  "/admin/api/hotspot/change",    HTTP_POST,   handleHotspotChange) \
    X(r_clients_hist, "/admin/api/clients/history",   HTTP_GET,    handleClientHistory) \
    X(r_log,          "/admin/api/log",               HTTP_GET,    handleLog)

#define ADMIN_ROUTE_PATH(name, path, method, fn) \
    static const char kRoutePath_##name[] PROGMEM = path;
ADMIN_ROUTE_LIST(ADMIN_ROUTE_PATH)
#undef ADMIN_ROUTE_PATH

bool AdminApi::dispatch(AsyncWebServerRequest *request)
{
    static const AdminRoute kRoutes[] = {
#define ADMIN_ROUTE_ENTRY(name, path, method, fn) \
        { kRoutePath_##name, method, &AdminApi::fn },
        ADMIN_ROUTE_LIST(ADMIN_ROUTE_ENTRY)
#undef ADMIN_ROUTE_ENTRY
    };
#undef ADMIN_ROUTE_LIST

    const String &url = request->url();
    const WebRequestMethod method = request->method();

    // Heap safety valve for admin routes only (never touches portal routes).
    // At low heap we must NOT allocate a 503 response: the library's
    // AsyncBasicResponse + addHeader would throw OOM and abort the chip.
    // Abort this connection instead (zero allocation); the UI reloads the
    // panel one at a time and retries on its next refresh.
    //
    // A WPA2 SoftAP leaves only ~3.0-3.4 KB free heap (vs ~8 KB when open),
    // so the threshold must be low enough for the admin page/login to load
    // in password mode. The transient WiFi-scan snapshot (~1.3 KB) is
    // released only when heap is genuinely tight — NOT on every admin
    // request and never on the scan-result poll itself. Releasing it
    // unconditionally made GET /admin/api/wifi-scan report
    // "state":"ready","count":0 after every scan ("0 network(s) found").
    if (url.startsWith("/admin")) {
        const bool scan_poll =
            (method == HTTP_GET && adminPathIs(url, "/admin/api/wifi-scan"));
        if (m_scan_recs && !scan_poll && ESP.getFreeHeap() < 3200) {
            freeScanRecs();
        }
        if (ESP.getFreeHeap() < 2200) {
            request->abort();
            return true;
        }
    }

    // Admin page (GET /admin or /admin/)
    if (method == HTTP_GET && adminPathIs(url, "/admin")) {
        handleAdminPage(request);
        return true;
    }

    for (size_t i = 0; i < sizeof(kRoutes) / sizeof(kRoutes[0]); ++i) {
        if (kRoutes[i].method == method &&
            adminPathIsFlash(url, kRoutes[i].path)) {
            (this->*kRoutes[i].fn)(request);
            return true;
        }
    }

    // POST /admin/api/wifi-scan arms a new scan (the GET route reports state).
    if (method == HTTP_POST && adminPathIs(url, "/admin/api/wifi-scan")) {
        if (!requireAuth(request)) {
            return true;
        }
        startScanRequest();
        request->send(202, "application/json",
                      "{\"ok\":true,\"state\":\"scanning\"}");
        return true;
    }

    return false;
}

void AdminApi::begin(AsyncWebServer &server)
{
    // Routing is dispatched through WebPortal's single catch-all handler
    // (see dispatch()) — no per-route handler objects are allocated.
    (void)server;
    Serial.println(F("[ADMIN] admin API routes registered"));
}

bool AdminApi::requireAuth(AsyncWebServerRequest *request)
{
    char token[40];
    if (!getAdminToken(request, token, sizeof(token))) {
        request->send(401, "application/json",
                      "{\"ok\":false,\"error\":\"not authenticated\"}");
        return false;
    }
    if (!AdminAuth::instance().checkToken(token)) {
        request->send(401, "application/json",
                      "{\"ok\":false,\"error\":\"session expired\"}");
        return false;
    }
    return true;
}

// Defense in depth: voucher/package mutations are rejected in WPA2 password
// mode (the UI hides/blocks those tabs, but direct API calls are refused too).
static bool rejectPasswordMode(AsyncWebServerRequest *request)
{
    if (!runtimePasswordMode()) {
        return false;
    }
    request->send(409, "application/json",
                  "{\"ok\":false,\"error\":\"voucher system is off "
                  "(WPA2 password mode)\"}");
    return true;
}

// ---------------------------------------------------------------------------
// Admin page + login
// ---------------------------------------------------------------------------

void AdminApi::handleAdminPage(AsyncWebServerRequest *request)
{
    // Serve admin.html from LittleFS. The page itself decides whether to show
    // the login form or the dashboard (it probes /admin/api/status).
    // Heap-safe chunked stream (see WebUtil.h) — the built-in file send
    // buffers the whole 40 KB page and stalls on a ~9 KB heap.
    if (LittleFS.exists("/admin.html")) {
        sendHtmlFile(request, "/admin.html");
    } else {
        request->send(500, "text/plain",
                      "admin.html missing — run 'pio run -t uploadfs'");
    }
}

void AdminApi::handleLogin(AsyncWebServerRequest *request)
{
    // Body: form-encoded password=...
    if (!request->hasParam("password", true)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing password\"}");
        return;
    }
    const String password = request->getParam("password", true)->value();

    char token[33];
    const int result = AdminAuth::instance().login(
        (uint32_t)request->client()->remoteIP(),
        password.c_str(), token, sizeof(token));

    switch (result) {
        case 0: {
            // Success: set the session cookie + JSON response. Language and
            // operating mode ride along so the admin UI can render the right
            // dashboard immediately without an extra /api/portal round-trip
            // (critical in WPA2 mode where free heap is tiny).
            char json[192];
            snprintf(json, sizeof(json),
                     "{\"ok\":true,\"token\":\"%s\",\"language\":\"%s\","
                     "\"open_ap\":%s,\"password_mode\":%s}",
                     token, appLanguage(),
                     runtimeOpenAp() ? "true" : "false",
                     runtimeOpenAp() ? "false" : "true");
            AsyncWebServerResponse *resp =
                request->beginResponse(200, "application/json", json);
            char cookie[96];
            snprintf(cookie, sizeof(cookie),
                     "famadmin=%s; Path=/; Max-Age=%lu; HttpOnly", token,
                     (unsigned long)ADMIN_SESSION_SECONDS);
            resp->addHeader("Set-Cookie", cookie);
            Logger::instance().log("[ADMIN] login OK from %s",
                                   request->client()->remoteIP().toString().c_str());
            request->send(resp);
            break;
        }
        case 1:
            Logger::instance().log("[ADMIN] login FAIL (wrong password) from %s",
                                   request->client()->remoteIP().toString().c_str());
            request->send(401, "application/json",
                          "{\"ok\":false,\"error\":\"wrong password\"}");
            break;
        default:
            request->send(429, "application/json",
                          "{\"ok\":false,\"error\":\"too many attempts — "
                          "wait 60 seconds\"}");
            break;
    }
}

void AdminApi::handleLogout(AsyncWebServerRequest *request)
{
    char token[40];
    if (getAdminToken(request, token, sizeof(token))) {
        AdminAuth::instance().logout(token);
    }
    AsyncWebServerResponse *resp = request->beginResponse(
        200, "application/json", "{\"ok\":true}");
    resp->addHeader("Set-Cookie", "famadmin=; Path=/; Max-Age=0");
    request->send(resp);
}

// ---------------------------------------------------------------------------
// Status / clients / sessions
// ---------------------------------------------------------------------------

void AdminApi::handleStatus(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }

    const uint32_t heap = ESP.getFreeHeap();
    const int rssi = (WiFi.status() == WL_CONNECTED) ? WiFi.RSSI() : 0;
    char uptime[24];
    SystemMonitor::formatUptime(SystemMonitor::instance().uptimeSeconds(),
                                uptime, sizeof(uptime));

    // Phase 12 diagnostics: chip identity, flash budget, sketch sizes.
    const uint32_t chip_id = ESP.getChipId();
    const uint32_t flash_sz = ESP.getFlashChipSize();
    const uint32_t sketch_sz = ESP.getSketchSize();
    const uint32_t free_sketch = ESP.getFreeSketchSpace();

    // LittleFS usage.
    FSInfo fsinfo;
    uint32_t fs_total = 0, fs_used = 0;
    if (LittleFS.info(fsinfo)) {
        fs_total = (uint32_t)fsinfo.totalBytes;
        fs_used = (uint32_t)fsinfo.usedBytes;
    }

    // Voucher counters (single scan of the voucher table).
    VoucherEngine &ve = VoucherEngine::instance();
    uint32_t v_unused = 0, v_used = 0, v_revoked = 0, v_expired = 0;
    const uint32_t now_epoch = VoucherEngine::epochNow();
    const bool clock_ok = VoucherEngine::clockValid();
    for (uint32_t i = 0; i < ve.totalCount(); ++i) {
        const VoucherEntry *e = ve.entryAt(i);
        if (!e) continue;
        if (e->used) {
            ++v_used;
        } else if (!e->active) {
            ++v_revoked;
        } else if (clock_ok && e->valid_days > 0) {
            const uint32_t exp = VoucherEngine::expiresAtEpoch(*e);
            if (exp != 0 && now_epoch >= exp) ++v_expired;
            else ++v_unused;
        } else {
            ++v_unused;
        }
    }

    const bool sta = NetworkManager::instance().is_sta_connected();
    const bool ap_up = NetworkManager::instance().is_ap_running() &&
                       (WiFi.getMode() & WIFI_AP);
    const bool napt = NetworkManager::instance().is_napt_active();
    const bool internet = sta && napt;
    const int dhcp_running =
        (wifi_softap_dhcps_status() == DHCP_STARTED) ? 1 : 0;
    const String reset_reason_s = ESP.getResetReason();
    const char *reset_reason = reset_reason_s.c_str();
    String reset_info = ESP.getResetInfo();
    char reset_short[64];
    snprintf(reset_short, sizeof(reset_short), "%s",
             reset_info.c_str());
    // getResetInfo() is "Reason: N" style ("Info: ..."); keep it short.
    if (strlen(reset_short) > 48) reset_short[48] = '\0';

    const uint32_t epoch = VoucherEngine::epochNow();
    char iso[24];
    VoucherEngine::formatIso8601(epoch, iso, sizeof(iso));
    char gw[16] = "", mask[16] = "";
    if (sta) {
        snprintf(gw, sizeof(gw), "%s", WiFi.gatewayIP().toString().c_str());
        snprintf(mask, sizeof(mask), "%s",
                 WiFi.subnetMask().toString().c_str());
    }
    // Precompute the String-returning values so no temporary String objects
    // stay alive across the big appendf() call (keeps this frame small).
    const String s_ap_ssid = WiFi.softAPSSID();
    const String s_ap_ip = WiFi.softAPIP().toString();
    const String s_sta_mac = WiFi.macAddress();
    const String s_sta_ip = sta ? WiFi.localIP().toString() : String();
    const String s_core = ESP.getCoreVersion();

    // Chunked response built in a growable request-scoped heap buffer
    // (~1.2 KB), streamed and freed when the response completes.
    ChunkedJson j;
    const bool open_ap = runtimeOpenAp();
    j.appendf("{\"ok\":true");
    j.appendfP(PSTR(",\"open_ap\":%s,\"password_mode\":%s"),
               open_ap ? "true" : "false",
               open_ap ? "false" : "true");
    j.appendfP(PSTR(",\"free_heap\":%u,\"min_free_heap\":%u,\"max_free_block\":%u,"
              "\"heap_fragmentation\":%u,\"free_stack\":%u,"
              "\"uptime\":\"%s\",\"uptime_seconds\":%lu,\"rssi\":%d,"
              "\"sta_connected\":%s,\"ap_running\":%s,\"napt_active\":%s,"
              "\"internet\":%s,\"dhcp_running\":%s,"
              "\"ap_clients\":%u,\"ap_ssid\":\"%s\",\"ap_ip\":\"%s\","
              "\"sta_mac\":\"%s\","
              "\"sta_ip\":\"%s\",\"sta_gateway\":\"%s\",\"sta_subnet\":\"%s\","
              "\"dns_total\":%lu,\"dns_blocked\":%lu,\"dns_forwarded\":%lu,"
              "\"napt_used\":%u,\"napt_max\":%u,\"napt_evicted\":%lu,"
              "\"live_sessions\":%u,\"auth_entries\":%d"),
              (unsigned)heap,
              (unsigned)SystemMonitor::instance().minFreeHeap(),
              (unsigned)ESP.getMaxFreeBlockSize(),
              (unsigned)ESP.getHeapFragmentation(),
              (unsigned)ESP.getFreeContStack(),
              uptime,
              (unsigned long)SystemMonitor::instance().uptimeSeconds(),
              rssi,
              sta ? "true" : "false",
              ap_up ? "true" : "false",
              napt ? "true" : "false",
              internet ? "true" : "false",
              dhcp_running ? "true" : "false",
              (unsigned)WiFi.softAPgetStationNum(),
              s_ap_ssid.c_str(), s_ap_ip.c_str(), s_sta_mac.c_str(),
              s_sta_ip.c_str(), gw, mask,
              (unsigned long)DnsDhcpManager::instance().queries_total(),
              (unsigned long)DnsDhcpManager::instance().queries_blocked(),
              (unsigned long)DnsDhcpManager::instance().queries_forwarded(),
              (unsigned)NetFilter::naptUsed(),
              (unsigned)NAPT_TABLE_SIZE,
              (unsigned long)NetFilter::evictedNapt(),
              (unsigned)SessionManager::instance().liveCount(),
              AuthState::instance().count());
    j.appendfP(PSTR(",\"total_vouchers\":%lu,\"unused_vouchers\":%lu,"
              "\"used_vouchers\":%lu,\"revoked_vouchers\":%lu,"
              "\"expired_vouchers\":%lu,\"active_vouchers\":%lu"),
              (unsigned long)ve.totalCount(),
              (unsigned long)v_unused, (unsigned long)v_used,
              (unsigned long)v_revoked, (unsigned long)v_expired,
              (unsigned long)ve.activeCount());
    j.appendfP(PSTR(",\"fs_total\":%u,\"fs_used\":%u,"
              "\"chip_id\":%u,\"flash_size\":%u,\"sketch_size\":%u,"
              "\"free_sketch\":%u,\"flash_real_size\":%u,"
              "\"cpu_mhz\":%u,\"sdk_version\":\"%s\",\"core_version\":\"%s\""),
              (unsigned)fs_total, (unsigned)fs_used,
              (unsigned)chip_id, (unsigned)flash_sz,
              (unsigned)sketch_sz, (unsigned)free_sketch,
              (unsigned)ESP.getFlashChipRealSize(),
              (unsigned)ESP.getCpuFreqMHz(),
              ESP.getSdkVersion(), s_core.c_str());
    j.appendfP(PSTR(",\"clock_valid\":%s,\"clock_epoch\":%lu,\"clock_iso\":\"%s\","
              "\"clock_policy\":\"%s\",\"timezone\":\"Asia/Dhaka\","
              "\"reset_reason\":\"%s\",\"reset_info\":\"%s\"}"),
              clock_ok ? "true" : "false", (unsigned long)epoch, iso,
              VoucherEngine::clockDeny() ? "deny" : "allow",
              reset_reason, reset_short);
    j.send(request);
}

// Most recent voucher redeemed by station `mac` (or nullptr). Used by the
// clients / sessions APIs to associate a live session with its voucher +
// package. Vouchers are MAC-bound; legacy unbound entries (all-zero MAC from
// old config files) cannot be attributed to a client and return nullptr.
static const VoucherEntry *voucherForClient(const uint8_t mac[6])
{
    if (!mac || macIsZero(mac)) {
        return nullptr;
    }
    return VoucherEngine::instance().findUsedByMac(mac);
}

// Resolve a station MAC for an admin request: prefer the `mac` query
// parameter (works for offline / just-left stations), else the live IP→MAC
// table (forcing one poll when the 2 s refresh has not run yet).
static bool resolveAdminMac(AsyncWebServerRequest *request, uint32_t ip,
                            uint8_t mac[6])
{
    memset(mac, 0, 6);
    if (request->hasParam("mac")) {
        uint8_t parsed[6];
        if (macFromStr(request->getParam("mac")->value().c_str(), parsed) &&
            !macIsZero(parsed)) {
            memcpy(mac, parsed, 6);
            return true;
        }
    }
    if (ip != 0 && ClientTracker::instance().macForIp(ip, mac) &&
        !macIsZero(mac)) {
        return true;
    }
    if (ip != 0) {
        ClientTracker::instance().refresh(true);
        if (ClientTracker::instance().macForIp(ip, mac) && !macIsZero(mac)) {
            return true;
        }
    }
    return false;
}

// True when voucher `e` is the most recent used voucher for its bound MAC and
// an active, unexpired session record exists for that MAC (online or
// offline). Used to decide whether deleting / suspending a voucher must cut
// the client's session.
static bool voucherBacksSession(const VoucherEntry *e)
{
    if (!e || !e->used || !e->active || macIsZero(e->used_by_mac)) {
        return false;
    }
    if (voucherForClient(e->used_by_mac) != e) {
        return false;
    }
    const SessionEntry *s = SessionManager::instance().findByMac(
        e->used_by_mac);
    return s && !SessionManager::isExpired(*s);
}

// True when that session is online and authenticated at its current IP
// ("session live" badge in the voucher table).
static bool voucherBacksLiveSession(const VoucherEntry *e)
{
    if (!voucherBacksSession(e)) {
        return false;
    }
    const SessionEntry *s = SessionManager::instance().findByMac(
        e->used_by_mac);
    return s && s->ip != 0 && AuthState::instance().is_authenticated(s->ip);
}

// Remaining entitlement for a client's current voucher/package, in seconds
// (0xFFFFFFFF = unlimited, 0 = time is over):
//   • Prefer the live SessionEntry bound to `mac` — this is the authoritative
//     monotonic clock and correctly reflects offline-paused short-term plans
//     (their frozen remaining time).
//   • Otherwise fall back to the voucher's wall-clock remaining time
//     (used_at + full TTL); e.g. after an admin Disconnect on a day plan.
//   • If a session record exists but has already expired, return 0 (never
//     revive a lapsed plan from the wall clock).
static uint32_t clientEntitlementRemaining(const uint8_t mac[6],
                                           const VoucherEntry *v)
{
    if (mac && !macIsZero(mac)) {
        const SessionEntry *s = SessionManager::instance().findByMac(mac);
        if (s && s->active) {
            if (SessionManager::isExpired(*s)) {
                return 0;
            }
            return SessionManager::remainingSeconds(*s);
        }
    }
    if (v) {
        return VoucherEngine::instance().remainingSecondsForVoucher(*v);
    }
    return 0;
}

// Streamed clients list: one JSON object per associated station, generated on
// demand into the chunked response (bounded RAM even with 16 stations).
struct ClientsStream : JsonStream {
    uint32_t idx = 0;
    bool header_done = false;
    bool first_client = true;
    bool done = false;
    char item[384];   // member: the stream object lives on the heap (worst case ~324 B with a 31-byte package name)

    bool addMore() override {
        if (done) {
            return false;   // terminate the chunked response
        }
        if (!header_done) {
            header_done = true;
            pending = "{\"ok\":true,\"clients\":[";
            return true;
        }
        while (idx < CLIENT_MAX_STATIONS) {
            const ClientRecord *c = ClientTracker::instance().entryAt(idx++);
            if (!c) continue;
            char ip_str[16];
            VoucherEngine::ipToString(c->ip, ip_str, sizeof(ip_str));
            const bool authed = AuthState::instance().is_authenticated(c->ip);
            const uint32_t now_ms = millis();
            const uint32_t now_epoch = VoucherEngine::epochNow();
            uint32_t connected_epoch = 0;
            if (c->connected_ms != 0 && now_ms >= c->connected_ms) {
                const uint32_t age = (now_ms - c->connected_ms) / 1000UL;
                connected_epoch = (now_epoch > age) ? (now_epoch - age) : 0;
            }
            const VoucherEntry *v = voucherForClient(c->mac);
            const PackageDef *pkg =
                v ? PackageManager::instance().getById(v->package_id) : nullptr;
            char vcode[12] = "";
            char pname[36] = "";
            char dname_esc[44] = "";
            if (v) snprintf(vcode, sizeof(vcode), "%s", v->code);
            if (pkg) snprintf(pname, sizeof(pname), "%s", pkg->name);
            json_escape(c->name, dname_esc, sizeof(dname_esc));

            // Session record for this station: by MAC first (survives DHCP IP
            // changes), then by IP (legacy IP-keyed sessions).
            const SessionEntry *se =
                SessionManager::instance().findByMac(c->mac);
            if (!se) {
                se = SessionManager::instance().findByIp(c->ip);
            }
            if (se && SessionManager::isExpired(*se)) {
                se = nullptr;
            }
            if (!pkg && se) {
                pkg = PackageManager::instance().getById(
                    (uint8_t)se->package_id);
                if (pkg) snprintf(pname, sizeof(pname), "%s", pkg->name);
            }
            uint32_t started_epoch = 0, expires_epoch = 0;
            int32_t remaining = 0;
            if (se) {
                const bool unlimited = SessionManager::isUnlimited(*se);
                started_epoch = SessionManager::startedEpoch(*se);
                if (unlimited) {
                    remaining = -1;          // unlimited
                    expires_epoch = 0;
                } else {
                    const uint32_t rem = SessionManager::remainingSeconds(*se);
                    remaining = (rem > 0x7FFFFFFFu) ? 0x7FFFFFFF : (int32_t)rem;
                    expires_epoch = SessionManager::expiresEpoch(*se);
                }
            }
            const bool blocked = AdminAuth::instance().isBlocked(c->mac);
            const bool admin_added = v && VoucherEngine::isAdminCode(v->code);
            const bool sess_paused = se && se->paused;
            bool can_auth = false;
            if (!authed && !blocked) {
                if (runtimePasswordMode()) {
                    // WPA2 password mode: voucher system is off; any connected
                    // unauthenticated client can be approved by the admin
                    // (unlimited voucher-less session).
                    can_auth = true;
                } else if (v && pkg && v->active) {
                    bool vexp = false;
                    if (v->valid_days > 0) {
                        if (!VoucherEngine::clockValid()) {
                            if (VoucherEngine::clockDeny()) vexp = true;
                        } else {
                            const uint32_t ex = VoucherEngine::expiresAtEpoch(*v);
                            if (ex != 0 && VoucherEngine::epochNow() >= ex) vexp = true;
                        }
                    }
                    // Only offer Authorize while the current package/voucher
                    // still has time left. Once the limit is over the admin
                    // must Add a new package (ADMN voucher) or the customer
                    // must redeem a new voucher in the portal.
                    if (!vexp) {
                        const uint32_t rem =
                            clientEntitlementRemaining(c->mac, v);
                        can_auth = (rem > 0);
                    }
                }
            }
            snprintf_P(item, sizeof(item),
                     PSTR("%s{\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\","
                     "\"ip\":\"%s\",\"authenticated\":%s,\"blocked\":%s,"
                     "\"can_authorize\":%s,"
                     "\"connected_at\":%lu,\"hostname\":\"%s\","
                     "\"voucher\":\"%s\",\"package\":\"%s\",\"package_id\":%u,"
                     "\"admin_added\":%s,\"session_paused\":%s,"
                     "\"session_started\":%lu,\"session_expires\":%lu,"
                     "\"remaining_seconds\":%ld}"),
                     first_client ? "" : ",",
                     c->mac[0], c->mac[1], c->mac[2],
                     c->mac[3], c->mac[4], c->mac[5],
                     ip_str,
                     authed ? "true" : "false",
                     blocked ? "true" : "false",
                     can_auth ? "true" : "false",
                     (unsigned long)connected_epoch, dname_esc, vcode, pname,
                     (unsigned)(pkg ? pkg->id : 0),
                     admin_added ? "true" : "false",
                     sess_paused ? "true" : "false",
                     (unsigned long)started_epoch,
                     (unsigned long)expires_epoch, (long)remaining);
            first_client = false;
            pending = item;
            return true;
        }
        done = true;
        pending = "]}";
        return true;
    }
};

void AdminApi::handleClients(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    SessionManager::instance().reconcile();
    auto stream = std::make_shared<ClientsStream>();
    sendJsonStream(request, stream);
}

void AdminApi::handleSessionsGet(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }

    ChunkedJson j;
    j.appendf("{\"ok\":true,\"sessions\":[");
    bool first = true;
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        const SessionEntry *s = SessionManager::instance().entryAt(i);
        if (!s || !s->active) {
            continue;
        }
        if (SessionManager::isExpired(*s)) {
            continue;
        }
        char ip_str[16] = "";
        if (s->ip != 0) {
            VoucherEngine::ipToString(s->ip, ip_str, sizeof(ip_str));
        }
        const bool unlimited = SessionManager::isUnlimited(*s);
        const uint32_t rem_raw = SessionManager::remainingSeconds(*s);
        const uint32_t remaining =
            (unlimited || rem_raw == 0xFFFFFFFFu) ? 0 : rem_raw;
        const uint32_t started_epoch = SessionManager::startedEpoch(*s);
        const uint32_t expires_epoch =
            unlimited ? 0 : SessionManager::expiresEpoch(*s);
        // Voucher/package are keyed by the session's station MAC; an offline
        // MAC-bound session (ip "") still resolves them. Sessions with
        // package_id 0 (password-mode admin approval) must always read
        // "Admin approval" and never show a stale voucher that happens to be
        // bound to the same MAC from an earlier open (voucher) mode.
        char vcode[12] = "", pname[36] = "";
        if (s->package_id == 0) {
            snprintf(pname, sizeof(pname), "%s", "Admin approval");
        } else {
            const VoucherEntry *v = voucherForClient(s->mac);
            const PackageDef *pkg =
                v ? PackageManager::instance().getById(v->package_id)
                  : PackageManager::instance().getById((uint8_t)s->package_id);
            if (v) snprintf(vcode, sizeof(vcode), "%s", v->code);
            if (pkg) snprintf(pname, sizeof(pname), "%s", pkg->name);
        }
        j.appendfP(PSTR("%s{\"ip\":\"%s\",\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\","
                  "\"package\":%u,\"package_name\":\"%s\",\"voucher\":\"%s\","
                  "\"started_at\":%lu,\"expires_at\":%lu,"
                  "\"remaining_seconds\":%lu,\"unlimited\":%s,\"online\":%s,"
                  "\"paused\":%s}"),
                  first ? "" : ",", ip_str,
                  s->mac[0], s->mac[1], s->mac[2],
                  s->mac[3], s->mac[4], s->mac[5],
                  (unsigned)s->package_id, pname, vcode,
                  (unsigned long)started_epoch,
                  (unsigned long)expires_epoch,
                  (unsigned long)remaining,
                  unlimited ? "true" : "false",
                  (s->ip != 0) ? "true" : "false",
                  s->paused ? "true" : "false");
        first = false;
    }
    j.appendf("]}\n");
    j.send(request);
}

void AdminApi::handleSessionTerminate(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    // Accept `mac` (preferred: works for offline sessions and DHCP IP
    // changes), `ip`, or both. At least one valid identifier is required.
    const bool has_ip = request->hasParam("ip");
    const bool has_mac = request->hasParam("mac");
    if (!has_ip && !has_mac) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing ip or mac\"}");
        return;
    }
    uint32_t ip = 0;
    if (has_ip) {
        const String ip_str = request->getParam("ip")->value();
        if (ip_str.length() > 0) {
            unsigned a = 0, b = 0, c = 0, d = 0;
            if (sscanf(ip_str.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4 ||
                a > 255 || b > 255 || c > 255 || d > 255) {
                request->send(400, "application/json",
                              "{\"ok\":false,\"error\":\"invalid ip\"}");
                return;
            }
            ip = a | (b << 8) | (c << 16) | (d << 24);
        }
    }
    uint8_t mac[6] = {0};
    bool have_mac = false;
    if (has_mac) {
        const String ms = request->getParam("mac")->value();
        if (ms.length() > 0) {
            if (!macFromStr(ms.c_str(), mac) || macIsZero(mac)) {
                request->send(400, "application/json",
                              "{\"ok\":false,\"error\":\"invalid mac\"}");
                return;
            }
            have_mac = true;
        }
    }
    if (ip == 0 && !have_mac) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"invalid ip\"}");
        return;
    }
    SessionManager::instance().terminateClient(ip, have_mac ? mac : nullptr);
    request->send(200, "application/json", "{\"ok\":true}");
}

// POST /admin/api/clients/authorize?ip=...[&mac=...][&package_id=N]
//   • Without package_id — resumes a client whose still-valid voucher/session
//     has time left (e.g. after an admin Disconnect), for the REMAINING time
//     only. When the package limit is over this is refused (409): the admin
//     must use Add (new ADMN voucher) or the customer redeems a new voucher.
//   • With package_id — "Add client": generates a new ADMN-XXXX voucher for
//     the selected package, marks it used by this client's MAC, and
//     authorizes the client immediately for that package's TTL.
void AdminApi::handleClientAuthorize(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    if (!request->hasParam("ip")) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing ip\"}");
        return;
    }
    const String ip_str = request->getParam("ip")->value();
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (sscanf(ip_str.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4 ||
        a > 255 || b > 255 || c > 255 || d > 255) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"invalid ip\"}");
        return;
    }
    const uint32_t ip = a | (b << 8) | (c << 16) | (d << 24);

    uint8_t mac[6] = {0};
    const bool have_mac = resolveAdminMac(request, ip, mac);
    if (have_mac && AdminAuth::instance().isBlocked(mac)) {
        request->send(403, "application/json",
                      "{\"ok\":false,\"error\":\"client is blocked\"}");
        return;
    }

    SessionManager &sm = SessionManager::instance();
    // Apply pending reconnects/expiries before checking live-session state.
    sm.reconcile();

    // --- WPA2 password mode: voucher system is off -------------------------
    // Only unlimited admin-approval sessions exist. No package/voucher is
    // involved: Authorize grants an unlimited session (package_id 0, ttl 0),
    // Disconnect (handleSessionTerminate) cuts it.
    if (runtimePasswordMode()) {
        if (request->hasParam("package_id")) {
            request->send(409, "application/json",
                          "{\"ok\":false,\"error\":\"voucher system is off "
                          "(WPA2 password mode)\"}");
            return;
        }
        if (AuthState::instance().is_authenticated(ip) ||
            (have_mac && sm.isMacLive(mac))) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"client is already authorized\"}");
            return;
        }
        sm.adopt(ip, have_mac ? mac : nullptr, 0, 0, false);
        Serial.printf("[ADMIN] client authorized (password mode) ip=%s\n",
                      ip_str.c_str());
        request->send(200, "application/json",
                      "{\"ok\":true,\"message\":\"authorized\","
                      "\"password_mode\":true,\"ttl\":0,\"unlimited\":true}");
        return;
    }

    // --- Admin-add flow: generate an ADMN-XXXX voucher for a package and
    //     authorize the client with it -------------------------------------
    if (request->hasParam("package_id")) {
        const int package_id =
            request->getParam("package_id")->value().toInt();
        if (package_id < 1 || package_id > 250) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"invalid package_id\"}");
            return;
        }
        const PackageDef *pkg =
            PackageManager::instance().getById((uint8_t)package_id);
        if (!pkg) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"unknown package_id\"}");
            return;
        }
        if (!have_mac) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"client not found\"}");
            return;
        }
        if (AuthState::instance().is_authenticated(ip) || sm.isMacLive(mac)) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"client is already authorized\"}");
            return;
        }
        char code[10] = "";
        if (!VoucherEngine::instance().generateAdmin((uint8_t)package_id,
                                                     mac, code)) {
            request->send(500, "application/json",
                          "{\"ok\":false,\"error\":\"voucher store full\"}");
            return;
        }
        // Same TTL resolution as VoucherEngine::ttlSecondsFor() with the
        // default (package) duration: 0 means unlimited.
        uint32_t ttl_s = 0;
        if (pkg->ttl_minutes != 0) {
            uint32_t mins = pkg->ttl_minutes;
            if (mins > PACKAGE_TTL_MINUTES_MAX) mins = PACKAGE_TTL_MINUTES_MAX;
            ttl_s = mins * 60UL;
        }
        sm.adopt(ip, mac, (uint8_t)package_id, ttl_s,
                 SessionManager::ttlIsPausable(ttl_s));
        char pkg_esc[60];
        json_escape(pkg->name, pkg_esc, sizeof(pkg_esc));
        char json[300];
        snprintf(json, sizeof(json),
                 "{\"ok\":true,\"message\":\"authorized\",\"admin_voucher\":true,"
                 "\"voucher\":\"%s\",\"package\":\"%s\",\"package_id\":%u,"
                 "\"ttl\":%lu,\"unlimited\":%s}",
                 code, pkg_esc, (unsigned)package_id, (unsigned long)ttl_s,
                 (ttl_s == 0) ? "true" : "false");
        Serial.printf("[ADMIN] client added ip=%s pkg=%s voucher=%s\n",
                      ip_str.c_str(), pkg->name, code);
        request->send(200, "application/json", json);
        return;
    }

    const VoucherEntry *v = voucherForClient(have_mac ? mac : nullptr);
    if (!v) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"no voucher found for this client\"}");
        return;
    }
    if (!v->active) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"voucher is suspended\"}");
        return;
    }
    {
        const VoucherEngine::RedeemResult vr =
            VoucherEngine::instance().checkValidity(*v);
        if (vr == VoucherEngine::CODE_CLOCK_INVALID) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"clock not synchronized\"}");
            return;
        }
        if (vr == VoucherEngine::CODE_EXPIRED) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"voucher expired\"}");
            return;
        }
    }
    const PackageDef *pkg = PackageManager::instance().getById(v->package_id);
    if (!pkg) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"package not found\"}");
        return;
    }
    // Only resume a still-valid entitlement for its REMAINING time. Once the
    // package limit is over, Authorize is refused: the admin must Add a new
    // package (new ADMN voucher) or the customer must redeem a new voucher
    // in the portal. Never re-grant a full TTL from an exhausted voucher.
    const uint32_t remaining = clientEntitlementRemaining(
        have_mac ? mac : nullptr, v);
    if (remaining == 0) {
        request->send(409, "application/json",
                      "{\"ok\":false,\"error\":\"package time is over — "
                      "add a new package or redeem a new voucher\"}");
        return;
    }
    const uint32_t full_ttl_s = VoucherEngine::instance().ttlSecondsFor(*v);
    const uint32_t ttl_s = (remaining == 0xFFFFFFFFu) ? 0 : remaining;

    sm.adopt(ip, have_mac ? mac : nullptr, v->package_id, ttl_s,
             SessionManager::ttlIsPausable(full_ttl_s));
    char pkg_esc[60];
    json_escape(pkg->name, pkg_esc, sizeof(pkg_esc));
    char json[224];
    snprintf(json, sizeof(json),
             "{\"ok\":true,\"message\":\"authorized\",\"package\":\"%s\","
             "\"ttl\":%lu,\"unlimited\":%s}",
             pkg_esc, (unsigned long)ttl_s,
             (ttl_s == 0) ? "true" : "false");
    Serial.printf("[ADMIN] client authorized ip=%s pkg=%s rem=%lu\n",
                  ip_str.c_str(), pkg->name, (unsigned long)ttl_s);
    request->send(200, "application/json", json);
}

// ---------------------------------------------------------------------------
// Vouchers (admin-flavoured wrappers around the same engine endpoints)
// ---------------------------------------------------------------------------

// Streamed voucher list — one object per entry, built on demand so even a full
// voucher table never needs a multi-KB buffer. Filters: all | active | used |
// revoked | expired. Each item carries price/duration/validity/expiry and
// computed status so the UI and export/print work from one source.
struct VouchersStream : JsonStream {
    String status;
    int limit = 50;
    uint32_t idx = 0;
    uint32_t listed = 0;
    bool header_done = false;
    bool footer_sent = false;
    bool first_item = true;
    uint32_t total = 0;
    char item[512];   // member: the stream object lives on the heap

    String footer() {
        String s;
        s.reserve(96);
        s += "],\"total\":";
        s += String((unsigned long)total);
        s += ",\"returned\":";
        s += String((unsigned long)listed);
        s += ",\"clock_valid\":";
        s += VoucherEngine::clockValid() ? "true" : "false";
        s += "}";
        return s;
    }

    bool addMore() override {
        if (footer_sent) {
            return false;
        }
        VoucherEngine &ve = VoucherEngine::instance();
        PackageManager &pm = PackageManager::instance();
        const uint32_t now_epoch = VoucherEngine::epochNow();
        const bool clock_ok = VoucherEngine::clockValid();
        if (!header_done) {
            header_done = true;
            total = ve.totalCount();
            pending = "{\"ok\":true,\"vouchers\":[";
            return true;
        }
        if (idx >= total || (int)listed >= limit) {
            footer_sent = true;
            pending = footer();
            return true;
        }
        while (idx < total && (int)listed < limit) {
            const VoucherEntry *e = ve.entryAt(idx++);
            if (!e) continue;

            // Derived status: used | revoked | expired | unused.
            const uint32_t exp_epoch =
                (e->valid_days > 0 && e->created_at > 0)
                    ? e->created_at + (uint32_t)e->valid_days * 86400UL
                    : 0;
            const bool expired = !e->used && e->active && e->valid_days > 0 &&
                                 clock_ok && exp_epoch != 0 &&
                                 now_epoch >= exp_epoch;
            const char *st = e->used
                                 ? (e->active ? "used" : "suspended")
                                 : (!e->active ? "revoked"
                                               : (expired ? "expired"
                                                          : "unused"));
            if (status == "active" && !(e->active && !e->used && !expired))
                continue;
            if (status == "used" && !e->used) continue;
            // Suspended (a.k.a. revoked): every voucher whose active flag is
            // off — unused suspended vouchers AND used vouchers whose live
            // session was cut. (Admin UI labels this filter "Suspended".)
            if ((status == "revoked" || status == "suspended") && e->active)
                continue;
            if (status == "expired" && !expired) continue;

            const PackageDef *pkg = pm.getById(e->package_id);
            const uint32_t ttl_s = ve.ttlSecondsFor(*e);
            const bool unlimited = (ttl_s == 0);
            const uint32_t dur_min = unlimited ? 0 : (ttl_s / 60UL);
            char pkg_esc[44];
            json_escape(pkg ? pkg->name : "?", pkg_esc, sizeof(pkg_esc));
            char created[24];
            VoucherEngine::formatIso8601(e->created_at, created,
                                         sizeof(created));
            char expires_iso[24] = "";
            if (exp_epoch != 0) {
                VoucherEngine::formatIso8601(exp_epoch, expires_iso,
                                             sizeof(expires_iso));
            }
            // used_by_mac is authoritative; used_by_ip is derived live from
            // ClientTracker (empty while the bound device is offline).
            char ip_str[16] = "";
            char mac_str[18] = "";
            if (e->used && !macIsZero(e->used_by_mac)) {
                macToStr(e->used_by_mac, mac_str);
                uint32_t live_ip = 0;
                if (ClientTracker::instance().ipForMac(e->used_by_mac,
                                                       live_ip) &&
                    live_ip != 0) {
                    VoucherEngine::ipToString(live_ip, ip_str, sizeof(ip_str));
                }
            }
            // "Active session" means this voucher is the one backing the
            // device's live, online session (most recent used voucher for
            // that MAC) — older used vouchers are just "used". A short-term
            // session whose device is offline is frozen and reported as
            // paused (remaining time preserved) instead of plain "used".
            const bool session_live =
                voucherBacksLiveSession(e);
            const bool session_paused = session_live
                ? false
                : voucherBacksSession(e) &&
                      SessionManager::instance()
                          .findByMac(e->used_by_mac)->paused;

            char used_iso[24] = "";
            if (e->used && e->used_at != 0) {
                VoucherEngine::formatIso8601(e->used_at, used_iso,
                                             sizeof(used_iso));
            }

            snprintf_P(item, sizeof(item),
                     PSTR("%s{\"id\":%lu,\"code\":\"%s\",\"package\":\"%s\","
                     "\"package_id\":%u,\"price_taka\":%u,"
                     "\"duration_minutes\":%lu,\"ttl_seconds\":%lu,"
                     "\"unlimited\":%s,"
                     "\"valid_days\":%u,\"active\":%s,\"suspended\":%s,"
                     "\"used\":%s,\"status\":\"%s\",\"session_live\":%s,"
                     "\"session_paused\":%s,"
                     "\"created\":\"%s\",\"expires\":\"%s\","
                     "\"used_by_ip\":\"%s\",\"used_by_mac\":\"%s\","
                     "\"used_at\":%lu,\"used_at_iso\":\"%s\"}"),
                     first_item ? "" : ",",
                     (unsigned long)e->id, e->code, pkg_esc,
                     (unsigned)e->package_id,
                     (unsigned)(pkg ? pkg->price_taka : 0),
                     (unsigned long)dur_min,
                     (unsigned long)ttl_s,
                     unlimited ? "true" : "false",
                     (unsigned)e->valid_days,
                     e->active ? "true" : "false",
                     !e->active ? "true" : "false",
                     e->used ? "true" : "false",
                     st, session_live ? "true" : "false",
                     session_paused ? "true" : "false",
                     created, expires_iso,
                     e->used ? ip_str : "", mac_str,
                     (unsigned long)e->used_at, used_iso);
            first_item = false;
            ++listed;
            pending = item;
            return true;
        }
        // Filter exhausted before limit — emit the closing fragment.
        idx = total;
        footer_sent = true;
        pending = footer();
        return true;
    }
};

void AdminApi::handleVoucherList(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    // Fresh IP/session-live data for MAC-bound vouchers.
    SessionManager::instance().reconcile();

    auto stream = std::make_shared<VouchersStream>();
    if (request->hasParam("status")) {
        stream->status = request->getParam("status")->value();
        stream->status.toLowerCase();
    } else {
        stream->status = "all";
    }
    int limit = 50;
    if (request->hasParam("limit")) {
        limit = request->getParam("limit")->value().toInt();
        if (limit < 1) limit = 1;
        if (limit > (int)VoucherEngine::MAX_VOUCHERS) {
            limit = (int)VoucherEngine::MAX_VOUCHERS;
        }
    }
    stream->limit = limit;
    sendJsonStream(request, stream);
}

void AdminApi::handleVoucherCreate(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    if (rejectPasswordMode(request)) {
        return;
    }
    if (!request->hasParam("package_id")) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing package_id\"}");
        return;
    }
    const int package_id = request->getParam("package_id")->value().toInt();
    int count = 1;
    if (request->hasParam("count")) {
        count = request->getParam("count")->value().toInt();
    }
    if (package_id < 1 || count < 1 || count > 50) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"invalid parameters\"}");
        return;
    }
    // Optional per-voucher overrides:
    //   ttl_unlimited=1                    -> never expires (custom)
    //   ttl_value=<n>&ttl_unit=minutes|days -> custom duration (0 = inherit)
    //   legacy ttl_minutes=<n>             -> minutes (<= 32767) or whole days
    //   valid_days=<d>                     -> validity window (0 = never)
    // Encoded into the existing 16-bit VoucherEntry field (no struct growth).
    uint16_t custom_ttl = 0;
    bool ttl_unlimited = false;

    if (request->hasParam("ttl_unlimited")) {
        const String v = request->getParam("ttl_unlimited")->value();
        ttl_unlimited = (v == "1" || v == "true" || v == "yes" || v == "on");
    }
    if (ttl_unlimited) {
        custom_ttl = VoucherEngine::encodeCustomTtl(0, false, true);
    } else if (request->hasParam("ttl_value") || request->hasParam("ttl_minutes")) {
        uint32_t val = 0;
        bool days = false;
        bool parsed = true;
        if (request->hasParam("ttl_value")) {
            const String vs = request->getParam("ttl_value")->value();
            char *end = nullptr;
            const long lv = strtol(vs.c_str(), &end, 10);
            if (vs.length() == 0 || !end || *end != '\0' || lv < 0) {
                parsed = false;
            } else {
                val = (uint32_t)lv;
            }
            String unit = "minutes";
            if (request->hasParam("ttl_unit")) {
                unit = request->getParam("ttl_unit")->value();
                unit.toLowerCase();
            }
            if (unit == "days" || unit == "day" || unit == "d") {
                days = true;
            } else if (unit == "minutes" || unit == "minute" ||
                       unit == "min" || unit == "m") {
                days = false;
            } else {
                request->send(400, "application/json",
                              "{\"ok\":false,\"error\":\"ttl_unit must be minutes or days\"}");
                return;
            }
        } else {
            // Legacy ttl_minutes parameter.
            const String vs = request->getParam("ttl_minutes")->value();
            char *end = nullptr;
            const long lv = strtol(vs.c_str(), &end, 10);
            if (vs.length() == 0 || !end || *end != '\0' || lv < 0) {
                parsed = false;
            } else {
                val = (uint32_t)lv;
            }
        }
        if (!parsed) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"custom TTL value is not a valid number\"}");
            return;
        }
        if (val == 0) {
            custom_ttl = 0;   // inherit package TTL
        } else if (days) {
            if (val > VoucherEngine::CUSTOM_TTL_MAX_DAYS) {
                request->send(400, "application/json",
                              "{\"ok\":false,\"error\":\"custom voucher TTL max 3650 days / 32767 minutes — choose Unlimited for longer\"}");
                return;
            }
            custom_ttl = VoucherEngine::encodeCustomTtl(val, true, false);
        } else if (val <= VoucherEngine::CUSTOM_TTL_MAX_MINUTES) {
            custom_ttl = VoucherEngine::encodeCustomTtl(val, false, false);
        } else if (val <= PACKAGE_TTL_MINUTES_MAX && (val % 1440UL) == 0 &&
                   (val / 1440UL) <= VoucherEngine::CUSTOM_TTL_MAX_DAYS) {
            custom_ttl = VoucherEngine::encodeCustomTtl(val / 1440UL, true, false);
        } else {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"custom voucher TTL max 32767 minutes or 3650 days — choose Unlimited for longer\"}");
            return;
        }
    }
    uint8_t valid_days = 0;
    if (request->hasParam("valid_days")) {
        int d = request->getParam("valid_days")->value().toInt();
        if (d < 0 || d > 255) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"valid_days must be 0-255\"}");
            return;
        }
        valid_days = (uint8_t)d;
    }

    const PackageDef *pkg = PackageManager::instance().getById((uint8_t)package_id);
    if (!pkg) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"unknown package_id\"}");
        return;
    }

    // Heap, not stack: 50 * 10 = 500 bytes would eat the 4 KB cont stack.
    char (*codes)[10] = (char (*)[10])calloc(50, 10);
    if (!codes) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"low memory\"}");
        return;
    }
    HeapGuard codes_guard(codes);
    uint32_t generated = 0;
    for (int i = 0; i < count; ++i) {
        if (!VoucherEngine::instance().generate((uint8_t)package_id,
                                                codes[generated], true,
                                                custom_ttl, valid_days)) {
            break;
        }
        ++generated;
    }
    if (generated == 0) {
        request->send(507, "application/json",
                      "{\"ok\":false,\"error\":\"voucher store full\"}");
        return;
    }

    // Effective session TTL for the response (0 = unlimited).
    uint32_t ttl_s = 0;
    if (custom_ttl == VoucherEngine::CUSTOM_TTL_UNLIMITED) {
        ttl_s = 0;
    } else if (custom_ttl != 0) {
        const uint32_t v = VoucherEngine::customTtlValue(custom_ttl);
        ttl_s = VoucherEngine::customTtlInDays(custom_ttl) ? v * 86400UL
                                                             : v * 60UL;
    } else {
        ttl_s = (pkg->ttl_minutes == 0) ? 0
                                        : (uint32_t)pkg->ttl_minutes * 60UL;
    }
    const bool unlimited = (ttl_s == 0);
    ChunkedJson j;
    j.appendf("{\"ok\":true,\"generated\":[");
    char pkg_esc[44];
    json_escape(pkg->name, pkg_esc, sizeof(pkg_esc));
    for (uint32_t i = 0; i < generated; ++i) {
        j.appendfP(PSTR("%s{\"code\":\"%s\",\"package\":\"%s\","
                  "\"ttl_seconds\":%lu,\"duration_minutes\":%lu,"
                  "\"unlimited\":%s,\"valid_days\":%u,\"price_taka\":%u}"),
                  (i > 0) ? "," : "", codes[i], pkg_esc,
                  (unsigned long)ttl_s,
                  (unsigned long)(ttl_s / 60UL),
                  unlimited ? "true" : "false",
                  (unsigned)valid_days,
                  (unsigned)pkg->price_taka);
    }
    j.appendf("],\"count\":%lu,\"valid_days\":%u,\"unlimited\":%s}\n",
              (unsigned long)generated, (unsigned)valid_days,
              unlimited ? "true" : "false");
    j.send(request);
}

void AdminApi::handleVoucherDelete(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    if (rejectPasswordMode(request)) {
        return;
    }
    if (!request->hasParam("id")) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing id\"}");
        return;
    }
    const String ids = request->getParam("id")->value();

    // Heap id list (64 * 4 = 256 bytes) — keeps handler frames small.
    uint32_t *id_list = (uint32_t *)calloc(64, sizeof(uint32_t));
    if (!id_list) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"low memory\"}");
        return;
    }
    HeapGuard id_guard(id_list);
    uint32_t id_count = 0;
    {
        const char *s = ids.c_str();
        int start = 0;
        while (id_count < 64) {
            const char *comma = strchr(s + start, ',');
            int end = comma ? (int)(comma - s) : (int)strlen(s);
            while (start < end && (s[start] == ' ' || s[start] == '\t')) ++start;
            while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t')) --end;
            if (end > start) {
                char token[12];
                int n = end - start;
                if (n >= (int)sizeof(token)) n = (int)sizeof(token) - 1;
                memcpy(token, s + start, (size_t)n);
                token[n] = '\0';
                id_list[id_count++] = (uint32_t)strtoul(token, nullptr, 10);
            }
            if (!comma) break;
            start = (int)(comma - s) + 1;
        }
    }
    if (id_count == 0) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"no valid ids\"}");
        return;
    }

    // Before removing anything, note which deleted vouchers currently back a
    // live (or offline-paused) session. Deleting a live voucher must cut the
    // client's session just like suspending it does, so the Clients list
    // flips to Auth=no and offers Add/Authorize again. Sessions are keyed by
    // station MAC, so capture the bound MACs (heap: 64 * 6 = 384 B).
    SessionManager::instance().reconcile();
    uint8_t (*cut_macs)[6] = (uint8_t (*)[6])calloc(id_count, 6);
    if (!cut_macs) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"low memory\"}");
        return;
    }
    HeapGuard cut_guard(cut_macs);
    for (uint32_t i = 0; i < id_count; ++i) {
        const VoucherEntry *ve =
            VoucherEngine::instance().findById(id_list[i]);
        if (voucherBacksSession(ve)) {
            memcpy(cut_macs[i], ve->used_by_mac, 6);
        }
    }

    uint32_t deleted = 0, not_found = 0;
    for (uint32_t i = 0; i < id_count; ++i) {
        if (VoucherEngine::instance().removeSingle(id_list[i]) ==
            VoucherEngine::DELETE_OK) {
            ++deleted;
        } else {
            ++not_found;
        }
    }

    bool session_cut = false;
    for (uint32_t i = 0; i < id_count; ++i) {
        if (!macIsZero(cut_macs[i])) {
            SessionManager::instance().terminateByMac(cut_macs[i]);
            session_cut = true;
            char mac_str[18];
            macToStr(cut_macs[i], mac_str);
            Serial.printf("[VOUCHER] delete cut live session mac=%s\n",
                          mac_str);
        }
    }

    char json[160];
    if (session_cut) {
        snprintf(json, sizeof(json),
                 "{\"ok\":true,\"deleted\":%lu,\"not_found\":%lu,"
                 "\"session_cut\":true}",
                 (unsigned long)deleted, (unsigned long)not_found);
    } else {
        snprintf(json, sizeof(json),
                 "{\"ok\":true,\"deleted\":%lu,\"not_found\":%lu}",
                 (unsigned long)deleted, (unsigned long)not_found);
    }
    request->send(200, "application/json", json);
}

void AdminApi::handleVoucherPatch(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    if (rejectPasswordMode(request)) {
        return;
    }
    if (!request->hasParam("id")) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing id\"}");
        return;
    }
    const uint32_t id = (uint32_t)request->getParam("id")->value().toInt();
    String action = "revoke";
    if (request->hasParam("action")) {
        action = request->getParam("action")->value();
        action.toLowerCase();
        action.trim();
    }

    const bool is_suspend = (action == "revoke" || action == "suspend" ||
                             action == "suspended");
    // Capture whether this voucher currently backs a session BEFORE revoking
    // clears its active flag (voucherBacksSession() requires active=true).
    uint8_t cut_mac[6] = {0};
    if (is_suspend) {
        SessionManager::instance().reconcile();
        const VoucherEntry *cur = VoucherEngine::instance().findById(id);
        if (voucherBacksSession(cur)) {
            memcpy(cut_mac, cur->used_by_mac, 6);
        }
    }

    VoucherEngine::ToggleResult result;
    // Accept both naming styles: suspend/activate (admin UI) and the original
    // revoke/activate pair. "active"/"resume" are tolerated aliases too.
    if (action == "activate" || action == "active" || action == "resume") {
        result = VoucherEngine::instance().activate(id);
    } else if (is_suspend) {
        result = VoucherEngine::instance().revoke(id);
    } else {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"action must be suspend or "
                      "activate\"}");
        return;
    }

    if (result == VoucherEngine::TOGGLE_NOT_FOUND) {
        request->send(404, "application/json",
                      "{\"ok\":false,\"error\":\"voucher not found\"}");
        return;
    }
    if (result != VoucherEngine::TOGGLE_OK) {
        request->send(409, "application/json",
                      "{\"ok\":false,\"error\":\"cannot activate a used "
                      "voucher\"}");
        return;
    }

    // Make the toggle REAL: a suspended/revoked voucher must cut the client's
    // LIVE internet too, not just block future redemptions. Vouchers are
    // MAC-bound: if this voucher was the one backing the device's session,
    // end that session by MAC (clears AuthState + the session table) so the
    // device cannot keep browsing (or reconnect) while suspended.
    bool session_cut = false;
    if (is_suspend && !macIsZero(cut_mac)) {
        SessionManager::instance().terminateByMac(cut_mac);
        session_cut = true;
        char mac_str[18];
        macToStr(cut_mac, mac_str);
        Serial.printf("[VOUCHER] suspend id=%lu cut live session mac=%s\n",
                      (unsigned long)id, mac_str);
    }

    request->send(200, "application/json",
                  session_cut ? "{\"ok\":true,\"session_cut\":true}"
                              : "{\"ok\":true}");
}

// ---------------------------------------------------------------------------
// Packages
// ---------------------------------------------------------------------------

void AdminApi::handlePackagesGet(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    PackageManager &pm = PackageManager::instance();

    ChunkedJson j;
    j.appendf("{\"ok\":true,\"packages\":[");
    for (uint32_t i = 0; i < pm.count(); ++i) {
        const PackageDef *pkg = pm.entryAt(i);
        if (!pkg) {
            continue;
        }
        char name_esc[44], desc_esc[52], inst_esc[84];
        json_escape(pkg->name, name_esc, sizeof(name_esc));
        json_escape(pkg->description, desc_esc, sizeof(desc_esc));
        json_escape(pkg->instructions, inst_esc, sizeof(inst_esc));
        j.appendfP(PSTR("%s{\"id\":%u,\"name\":\"%s\",\"ttl_minutes\":%lu,"
                  "\"price_taka\":%u,\"description\":\"%s\","
                  "\"instructions\":\"%s\"}"),
                  (i > 0) ? "," : "",
                  (unsigned)pkg->id, name_esc,
                  (unsigned long)pkg->ttl_minutes,
                  (unsigned)pkg->price_taka,
                  desc_esc, inst_esc);
    }
    j.appendf("]}\n");
    j.send(request);
}

// ---------------------------------------------------------------------------
// Minimal strict JSON helpers for POST /admin/api/packages.
//
// The old parser split the body on '}' and copied raw bytes between quotes,
// which broke whenever a string contained '}' or an escaped quote / \uXXXX
// sequence (Bengali text sent with JSON.stringify escapes, etc.). These
// helpers decode JSON strings (\" \\ \/ \b \f \n \r \t \uXXXX incl. surrogate
// pairs -> UTF-8), skip unknown values with brace/bracket matching, and report
// the first invalid entry instead of silently dropping packages.
// ---------------------------------------------------------------------------
static void pjSkipWs(const char *&p)
{
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        ++p;
    }
}

static bool pjHex4(const char *p, uint32_t &out)
{
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        const char c = p[i];
        v <<= 4;
        if (c >= '0' && c <= '9') v |= (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v |= (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v |= (uint32_t)(c - 'A' + 10);
        else return false;
    }
    out = v;
    return true;
}

// Decode a JSON string at p (must point at the opening '"'). Writes UTF-8 into
// dst (cap bytes incl. NUL) when dst != nullptr. Returns:
//   1 = ok, -1 = text longer than cap-1 bytes (dst holds truncated text),
//   0 = malformed JSON. Out-of-range code points become U+FFFD.
static int pjReadString(const char *&p, char *dst, size_t cap)
{
    if (*p != '"') {
        return 0;
    }
    ++p;
    size_t len = 0;
    bool overflow = false;
    auto putByte = [&](uint8_t b) {
        if (dst && cap > 0) {
            if (len < cap - 1) {
                dst[len] = (char)b;
            } else {
                overflow = true;
            }
        }
        ++len;
    };
    for (;;) {
        const uint8_t c = (uint8_t)*p;
        if (c == 0) {
            return 0;
        }
        if (c == '"') {
            ++p;
            break;
        }
        if (c < 0x20) {
            return 0;   // raw control characters are not valid JSON
        }
        if (c == '\\') {
            ++p;
            const char e = *p;
            if (!e) {
                return 0;
            }
            ++p;
            switch (e) {
                case '"':  putByte('"');  break;
                case '\\': putByte('\\'); break;
                case '/':  putByte('/');  break;
                case 'b':  putByte('\b'); break;
                case 'f':  putByte('\f'); break;
                case 'n':  putByte('\n'); break;
                case 'r':  putByte('\r'); break;
                case 't':  putByte('\t'); break;
                case 'u': {
                    uint32_t u = 0;
                    if (!pjHex4(p, u)) {
                        return 0;
                    }
                    p += 4;
                    if (u >= 0xD800 && u <= 0xDBFF) {
                        if (p[0] != '\\' || p[1] != 'u') {
                            return 0;
                        }
                        uint32_t lo = 0;
                        if (!pjHex4(p + 2, lo) || lo < 0xDC00 || lo > 0xDFFF) {
                            return 0;
                        }
                        p += 6;
                        u = 0x10000u + ((u - 0xD800u) << 10) + (lo - 0xDC00u);
                    } else if (u >= 0xDC00 && u <= 0xDFFF) {
                        return 0;   // lone low surrogate
                    }
                    if (u < 0x80) {
                        putByte((uint8_t)u);
                    } else if (u < 0x800) {
                        putByte((uint8_t)(0xC0 | (u >> 6)));
                        putByte((uint8_t)(0x80 | (u & 0x3F)));
                    } else if (u < 0x10000) {
                        putByte((uint8_t)(0xE0 | (u >> 12)));
                        putByte((uint8_t)(0x80 | ((u >> 6) & 0x3F)));
                        putByte((uint8_t)(0x80 | (u & 0x3F)));
                    } else {
                        putByte((uint8_t)(0xF0 | (u >> 18)));
                        putByte((uint8_t)(0x80 | ((u >> 12) & 0x3F)));
                        putByte((uint8_t)(0x80 | ((u >> 6) & 0x3F)));
                        putByte((uint8_t)(0x80 | (u & 0x3F)));
                    }
                    break;
                }
                default:
                    return 0;   // invalid escape
            }
        } else {
            putByte(c);   // raw byte (UTF-8 multi-byte bytes pass through)
            ++p;
        }
    }
    if (dst && cap > 0) {
        dst[(len < cap) ? len : (cap - 1)] = '\0';
    }
    return overflow ? -1 : 1;
}

// Read an unsigned JSON integer. Returns 1 ok, 0 not a number, -1 overflow.
static int pjReadUInt(const char *&p, uint32_t &out)
{
    pjSkipWs(p);
    if (*p < '0' || *p > '9') {
        return 0;
    }
    uint64_t v = 0;
    while (*p >= '0' && *p <= '9') {
        v = v * 10ULL + (uint64_t)(*p - '0');
        if (v > 0xFFFFFFFFULL) {
            return -1;
        }
        ++p;
    }
    out = (uint32_t)v;
    return 1;
}

// Skip any JSON value (string / object / array / number / literal).
static bool pjSkipValue(const char *&p)
{
    pjSkipWs(p);
    if (*p == '"') {
        return pjReadString(p, nullptr, 0) == 1;
    }
    if (*p == '{' || *p == '[') {
        int braces = 0, brackets = 0;
        do {
            if (*p == '\0') {
                return false;
            }
            if (*p == '"') {
                if (pjReadString(p, nullptr, 0) != 1) {
                    return false;
                }
                continue;
            }
            if (*p == '{') ++braces;
            else if (*p == '}') --braces;
            else if (*p == '[') ++brackets;
            else if (*p == ']') --brackets;
            ++p;
        } while (braces > 0 || brackets > 0);
        return true;
    }
    const char *start = p;
    while (*p && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        ++p;
    }
    return p > start;
}

enum PjPkgErr : uint8_t {
    PJ_OK = 0,
    PJ_MALFORMED,
    PJ_ID,
    PJ_NAME,
    PJ_NAME_LONG,
    PJ_TTL,
    PJ_PRICE,
    PJ_DESC_LONG,
    PJ_INST_LONG,
    PJ_TEXT
};

static const char *pjPkgErrText(PjPkgErr e)
{
    switch (e) {
        case PJ_MALFORMED:  return "malformed JSON";
        case PJ_ID:         return "package id must be 1-250";
        case PJ_NAME:       return "package name must be 1-31 bytes";
        case PJ_NAME_LONG:  return "package name too long (max 31 bytes; Bengali letters use 3 bytes each)";
        case PJ_TTL:        return "TTL must be 0 (unlimited) or up to 5256000 minutes (10 years)";
        case PJ_PRICE:      return "price must be 1-65535 taka";
        case PJ_DESC_LONG:  return "description too long (max 39 bytes; Bengali letters use 3 bytes each)";
        case PJ_INST_LONG:  return "instructions too long (max 63 bytes; Bengali letters use 3 bytes each)";
        case PJ_TEXT:       return "text contains control characters, quotes or backslashes (not supported by the storage format)";
        default:            return "invalid package";
    }
}

static bool pjBadText(const char *s)
{
    for (const char *q = s; *q; ++q) {
        const unsigned char c = (unsigned char)*q;
        if (c < 0x20 || c == '"' || c == '\\') {
            return true;
        }
    }
    return false;
}

// Parse one package object at p (must point at '{').
static PjPkgErr pjParsePackage(const char *&p, PackageDef &out)
{
    memset(&out, 0, sizeof(out));
    bool has_id = false, has_name = false, has_ttl = false, has_price = false;
    uint32_t id = 0, ttl = 0, price = 0;
    bool name_long = false, desc_long = false, inst_long = false;

    pjSkipWs(p);
    if (*p != '{') {
        return PJ_MALFORMED;
    }
    ++p;
    bool first = true;
    for (;;) {
        pjSkipWs(p);
        if (*p == '}') {
            ++p;
            break;
        }
        if (!first) {
            if (*p != ',') {
                return PJ_MALFORMED;
            }
            ++p;
            pjSkipWs(p);
        }
        first = false;
        char key[24];
        if (pjReadString(p, key, sizeof(key)) != 1) {
            return PJ_MALFORMED;
        }
        pjSkipWs(p);
        if (*p != ':') {
            return PJ_MALFORMED;
        }
        ++p;
        pjSkipWs(p);

        if (strcmp(key, "id") == 0) {
            if (pjReadUInt(p, id) != 1) return PJ_ID;
            has_id = true;
        } else if (strcmp(key, "name") == 0) {
            const int r = pjReadString(p, out.name, sizeof(out.name));
            if (r == 0) return PJ_MALFORMED;
            if (r < 0) name_long = true;
            has_name = true;
        } else if (strcmp(key, "ttl_minutes") == 0) {
            if (pjReadUInt(p, ttl) != 1) return PJ_TTL;
            has_ttl = true;
        } else if (strcmp(key, "price_taka") == 0) {
            if (pjReadUInt(p, price) != 1) return PJ_PRICE;
            has_price = true;
        } else if (strcmp(key, "description") == 0) {
            const int r = pjReadString(p, out.description, sizeof(out.description));
            if (r == 0) return PJ_MALFORMED;
            if (r < 0) desc_long = true;
        } else if (strcmp(key, "instructions") == 0) {
            const int r = pjReadString(p, out.instructions, sizeof(out.instructions));
            if (r == 0) return PJ_MALFORMED;
            if (r < 0) inst_long = true;
        } else {
            if (!pjSkipValue(p)) {
                return PJ_MALFORMED;
            }
        }
    }

    if (!has_id || id == 0 || id > 250) return PJ_ID;
    if (name_long) return PJ_NAME_LONG;
    if (!has_name || out.name[0] == '\0') return PJ_NAME;
    if (!has_ttl || ttl > PACKAGE_TTL_MINUTES_MAX) return PJ_TTL;
    if (!has_price || price == 0 || price > 65535) return PJ_PRICE;
    if (desc_long) return PJ_DESC_LONG;
    if (inst_long) return PJ_INST_LONG;
    if (pjBadText(out.name) || pjBadText(out.description) ||
        pjBadText(out.instructions)) {
        return PJ_TEXT;
    }
    out.id = (uint8_t)id;
    out.ttl_minutes = ttl;
    out.price_taka = (uint16_t)price;
    return PJ_OK;
}

// Collect a POST body into a transient heap buffer (max ADMIN_BODY_MAX bytes)
// via AdminApi::collectBody() → adminBodyCollect(). handlePackagesSet()
// parses it after the body has fully arrived.

void AdminApi::handlePackagesSet(AsyncWebServerRequest *request)
{
    AdminBodyGuard body_guard;   // frees the transient JSON body on return
    if (!requireAuth(request)) {
        return;
    }
    if (rejectPasswordMode(request)) {
        return;
    }

    // Body collected into s_restore_body by collectBody().
    char *body = s_restore_body;
    if (!body || body[0] == '\0') {
        if (s_body_too_large) {
            request->send(413, "application/json",
                          "{\"ok\":false,\"error\":\"packages body too large (max 4096 bytes)\"}");
        } else {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"empty request body\"}");
        }
        return;
    }

    // Transient heap package table (no 1.1 KB stack copy: this handler runs
    // on the 4 KB cont stack).
    PackageDef *pkgs =
        (PackageDef *)calloc(PACKAGE_MAX_PACKAGES, sizeof(PackageDef));
    HeapGuard pkgs_guard(pkgs);
    if (!pkgs) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"low memory\"}");
        return;
    }
    uint32_t n = 0;

    // Locate the "packages" array: {"packages":[...]} or a bare [...] array.
    const char *p = body;
    pjSkipWs(p);
    const char *arr = nullptr;
    if (*p == '[') {
        arr = p;
    } else if (*p == '{') {
        ++p;
        bool key_ok = true;
        while (*p) {
            pjSkipWs(p);
            if (*p == '}') {
                break;
            }
            if (*p == ',') {
                ++p;
                continue;
            }
            char key[24];
            if (pjReadString(p, key, sizeof(key)) != 1) {
                key_ok = false;
                break;
            }
            pjSkipWs(p);
            if (*p != ':') {
                key_ok = false;
                break;
            }
            ++p;
            pjSkipWs(p);
            if (strcmp(key, "packages") == 0 && *p == '[') {
                arr = p;
                break;
            }
            if (!pjSkipValue(p)) {
                key_ok = false;
                break;
            }
        }
        (void)key_ok;
    }
    if (!arr) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"no packages array\"}");
        return;
    }

    // Parse each object in the array. The first invalid entry rejects the
    // whole request with a descriptive message (nothing is saved partially).
    char errmsg[180] = "";
    bool bad = false;
    ++arr;   // skip '['
    for (;;) {
        pjSkipWs(arr);
        if (*arr == ']') {
            ++arr;
            break;
        }
        if (*arr == '\0') {
            snprintf(errmsg, sizeof(errmsg),
                     "unterminated packages array (missing ']')");
            bad = true;
            break;
        }
        if (*arr != '{') {
            snprintf(errmsg, sizeof(errmsg),
                     "package #%u: expected '{'", (unsigned)(n + 1));
            bad = true;
            break;
        }
        if (n >= PACKAGE_MAX_PACKAGES) {
            snprintf(errmsg, sizeof(errmsg),
                     "too many packages (max %u)", (unsigned)PACKAGE_MAX_PACKAGES);
            bad = true;
            break;
        }
        PackageDef &out = pkgs[n];
        const PjPkgErr pe = pjParsePackage(arr, out);
        if (pe != PJ_OK) {
            snprintf(errmsg, sizeof(errmsg), "package #%u: %s",
                     (unsigned)(n + 1), pjPkgErrText(pe));
            Serial.printf("[ADMIN] packages: rejected entry #%u — %s\n",
                          (unsigned)(n + 1), pjPkgErrText(pe));
            bad = true;
            break;
        }
        bool dup = false;
        for (uint32_t k = 0; k < n; ++k) {
            if (pkgs[k].id == out.id) {
                dup = true;
                break;
            }
        }
        if (dup) {
            snprintf(errmsg, sizeof(errmsg),
                     "package #%u: duplicate package id %u",
                     (unsigned)(n + 1), (unsigned)out.id);
            bad = true;
            break;
        }
        ++n;
        pjSkipWs(arr);
        if (*arr == ',') {
            ++arr;
            continue;
        }
        if (*arr == ']') {
            ++arr;
            break;
        }
        snprintf(errmsg, sizeof(errmsg),
                 "package #%u: expected ',' or ']' after object",
                 (unsigned)n);
        bad = true;
        break;
    }

    if (bad) {
        char errbody[300];
        char esc[200];
        json_escape(errmsg, esc, sizeof(esc));
        snprintf(errbody, sizeof(errbody),
                 "{\"ok\":false,\"error\":\"%s\"}", esc);
        request->send(400, "application/json", errbody);
        return;
    }
    if (n == 0) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"no packages in array\"}");
        return;
    }

    if (!PackageManager::instance().save(pkgs, n)) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"save failed\"}");
        return;
    }

    char json[64];
    snprintf(json, sizeof(json), "{\"ok\":true,\"count\":%u}", (unsigned)n);
    Serial.printf("[ADMIN] packages replaced: %u entries\n", (unsigned)n);
    request->send(200, "application/json", json);
}

// ---------------------------------------------------------------------------
// Payment
// ---------------------------------------------------------------------------

void AdminApi::handlePaymentGet(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    const PaymentSettings &s = PaymentManager::instance().settings();

    ChunkedJson j;
    char esc[220];
    j.appendf("{\"ok\":true,\"bkash_number\":\"");
    json_escape(s.bkash_number, esc, sizeof(esc));
    j.appendf("%s\",\"bkash_instructions\":\"", esc);
    json_escape(s.bkash_instructions, esc, sizeof(esc));
    j.appendf("%s\",\"nagad_number\":\"", esc);
    json_escape(s.nagad_number, esc, sizeof(esc));
    j.appendf("%s\",\"nagad_instructions\":\"", esc);
    json_escape(s.nagad_instructions, esc, sizeof(esc));
    j.appendf("%s\",\"whatsapp\":\"", esc);
    json_escape(s.whatsapp, esc, sizeof(esc));
    j.appendf("%s\",\"reference\":\"", esc);
    json_escape(s.reference, esc, sizeof(esc));
    j.appendf("%s\"}\n", esc);
    j.send(request);
}

void AdminApi::handlePaymentSet(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }

    // Body: form fields (the admin page submits form-encoded for simplicity).
    // Heap, not stack: PaymentSettings is ~830 bytes and admin handlers run
    // on the 4 KB cont stack.
    PaymentSettings *next =
        (PaymentSettings *)calloc(1, sizeof(PaymentSettings));
    if (!next) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"low memory\"}");
        return;
    }
    HeapGuard next_guard(next);
    auto field = [&](const char *name, char *dst, size_t sz) {
        memset(dst, 0, sz);
        if (request->hasParam(name, true)) {
            String v = request->getParam(name, true)->value();
            v.toCharArray(dst, sz);
        }
    };
    field("bkash_number", next->bkash_number, sizeof(next->bkash_number));
    field("bkash_instructions", next->bkash_instructions,
          sizeof(next->bkash_instructions));
    field("nagad_number", next->nagad_number, sizeof(next->nagad_number));
    field("nagad_instructions", next->nagad_instructions,
          sizeof(next->nagad_instructions));
    field("whatsapp", next->whatsapp, sizeof(next->whatsapp));
    // Keep the existing reference text if an older client does not submit it.
    if (request->hasParam("reference", true)) {
        field("reference", next->reference, sizeof(next->reference));
    } else {
        snprintf(next->reference, sizeof(next->reference), "%s",
                 PaymentManager::instance().settings().reference);
    }

    if (!PaymentManager::instance().save(*next)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"invalid payment settings\"}");
        return;
    }
    request->send(200, "application/json", "{\"ok\":true}");
}

// ---------------------------------------------------------------------------
// Blocklist
// ---------------------------------------------------------------------------

void AdminApi::handleBlockedGet(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    ChunkedJson j;
    j.appendf("{\"ok\":true,\"blocked\":[");
    bool first = true;
    for (uint32_t i = 0; i < ADMIN_MAX_BLOCKED_MACS; ++i) {
        const uint8_t *mac = AdminAuth::instance().blockedAt(i);
        if (!mac) {
            continue;
        }
        j.appendf("%s\"%02X:%02X:%02X:%02X:%02X:%02X\"",
                  first ? "" : ",",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        first = false;
    }
    j.appendf("]}\n");
    j.send(request);
}

void AdminApi::handleBlockedSet(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    if (!request->hasParam("mac")) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing mac\"}");
        return;
    }
    const String mac_str = request->getParam("mac")->value();
    String action = "block";
    if (request->hasParam("action")) {
        action = request->getParam("action")->value();
        action.toLowerCase();
        action.trim();
    }

    uint8_t mac[6];
    unsigned m[6];
    if (sscanf(mac_str.c_str(), "%02x:%02x:%02x:%02x:%02x:%02x",
               &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 6) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"invalid mac format\"}");
        return;
    }
    for (int i = 0; i < 6; ++i) {
        mac[i] = (uint8_t)m[i];
    }

    bool ok;
    if (action == "unblock") {
        ok = AdminAuth::instance().unblockMac(mac);
    } else {
        ok = AdminAuth::instance().blockMac(mac);
    }
    if (!ok) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"blocklist full or save "
                      "failed\"}");
        return;
    }
    request->send(200, "application/json", "{\"ok\":true}");
}

// ---------------------------------------------------------------------------
// Report / password
// ---------------------------------------------------------------------------

void AdminApi::handleReport(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    VoucherEngine &ve = VoucherEngine::instance();
    PackageManager &pm = PackageManager::instance();

    const uint32_t now = VoucherEngine::epochNow();
    const uint32_t today_midnight = (now / 86400UL) * 86400UL;

    uint32_t total_used = 0, today_issued = 0, today_redeemed = 0;
    uint32_t v_unused = 0, v_revoked = 0, v_expired = 0;
    uint32_t pkg_issued[8] = {0};
    uint32_t pkg_redeemed[8] = {0};
    const bool clock_ok = VoucherEngine::clockValid();

    for (uint32_t i = 0; i < ve.totalCount(); ++i) {
        const VoucherEntry *e = ve.entryAt(i);
        if (!e) {
            continue;
        }
        if (clock_ok && e->created_at >= today_midnight) {
            ++today_issued;
        }
        if (e->used) {
            ++total_used;
            if (clock_ok && e->used_at >= today_midnight) {
                ++today_redeemed;
            }
        } else if (!e->active) {
            ++v_revoked;
        } else if (clock_ok && e->valid_days > 0) {
            const uint32_t exp = VoucherEngine::expiresAtEpoch(*e);
            if (exp != 0 && now >= exp) ++v_expired;
            else ++v_unused;
        } else {
            ++v_unused;
        }
        if (e->package_id >= 1 && e->package_id <= 8) {
            ++pkg_issued[e->package_id - 1];
            if (e->used) {
                ++pkg_redeemed[e->package_id - 1];
            }
        }
    }

    ChunkedJson j;
    j.appendfP(PSTR("{\"ok\":true,\"total_generated\":%lu,\"total_used\":%lu,"
              "\"total_active\":%lu,\"unused_vouchers\":%lu,"
              "\"expired_vouchers\":%lu,\"revoked_vouchers\":%lu,"
              "\"today_issued\":%lu,\"today_redeemed\":%lu,"
              "\"clock_valid\":%s,\"top_packages\":["),
              (unsigned long)ve.totalCount(),
              (unsigned long)total_used,
              (unsigned long)ve.activeCount(),
              (unsigned long)v_unused,
              (unsigned long)v_expired,
              (unsigned long)v_revoked,
              (unsigned long)today_issued,
              (unsigned long)today_redeemed,
              clock_ok ? "true" : "false");
    bool first = true;
    char pkg_esc[44];
    for (uint32_t i = 0; i < pm.count() && i < 8; ++i) {
        const PackageDef *pkg = pm.entryAt(i);
        if (!pkg) {
            continue;
        }
        json_escape(pkg->name, pkg_esc, sizeof(pkg_esc));
        const uint32_t issued =
            (pkg->id >= 1 && pkg->id <= 8) ? pkg_issued[pkg->id - 1] : 0;
        const uint32_t redeemed =
            (pkg->id >= 1 && pkg->id <= 8) ? pkg_redeemed[pkg->id - 1] : 0;
        j.appendfP(PSTR("%s{\"id\":%u,\"name\":\"%s\",\"issued\":%lu,"
                  "\"redeemed\":%lu,\"price_taka\":%u}"),
                  first ? "" : ",", (unsigned)pkg->id, pkg_esc,
                  (unsigned long)issued, (unsigned long)redeemed,
                  (unsigned)pkg->price_taka);
        first = false;
    }
    j.appendf("]}\n");
    j.send(request);
}

void AdminApi::handlePassword(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    if (!request->hasParam("password", true)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing password\"}");
        return;
    }
    const String pw = request->getParam("password", true)->value();
    if (!AdminAuth::instance().setPassword(pw.c_str())) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"password too weak "
                      "(min 4 chars) or save failed\"}");
        return;
    }
    request->send(200, "application/json", "{\"ok\":true}");
}

// ---------------------------------------------------------------------------
// Backup / restore
// ---------------------------------------------------------------------------

// Stream one file's contents into the response stream as a JSON string
// value (escaped), under `key`.
// Streaming backup generator. Each addMore() call emits one small fragment:
// JSON header, per-section header, escaped 96-byte file chunks, closing quote,
// and finally the closing brace. Memory stays bounded (~a few hundred bytes)
// regardless of config file size, and the response goes through sendChunked()
// so the HTTP status line/headers are sent correctly (the old raw
// client->write() approach produced a body with no HTTP headers followed by
// the server's 501 "Handler did not handle the request").
struct BackupStream : JsonStream {
    struct Section { const char *key; const char *path; };
    static const uint8_t kSectionCount = 8;

    int8_t sec = 0;
    File f;
    bool in_sec = false;
    bool first_sec = true;
    bool started = false;
    bool all_done = false;

    static const Section &sectionAt(uint8_t i) {
        static const Section kSecs[] = {
            { "network",  "/config/network.json"  },
            { "packages", "/config/packages.json" },
            { "vouchers", "/config/vouchers.json" },
            { "payments", "/config/payments.json" },
            { "portal",   "/config/portal.json"   },
            { "admin",    "/config/admin.json"    },
            { "free_trials", "/config/free_trials.json" },
            { "sessions", "/config/sessions.json" },
        };
        return kSecs[i];
    }

    bool addMore() override {
        if (all_done) {
            return false;
        }
        if (!started) {
            started = true;
            pending = "{\"ok\":true,\"schema_version\":1";
            return true;
        }
        while (sec < (int8_t)kSectionCount) {
            const Section &s = sectionAt((uint8_t)sec);
            if (!in_sec) {
                if (!LittleFS.exists(s.path)) {
                    ++sec;
                    continue;
                }
                f = LittleFS.open(s.path, "r");
                if (!f) {
                    ++sec;
                    continue;
                }
                in_sec = true;
                pending = "";
                pending.reserve(24 + strlen(s.key));
                // The header ends with a bare number (no trailing comma) and
                // every section follows the previous value, so EVERY section
                // key must be preceded by a comma. (The old first_sec guard
                // omitted the first comma, producing invalid JSON.)
                pending += ',';
                pending += '"';
                pending += s.key;
                pending += "\":\"";
                first_sec = false;
                return true;
            }
            for (;;) {
                uint8_t buf[96];
                const int n = f.read(buf, sizeof(buf));
                if (n <= 0) {
                    f.close();
                    in_sec = false;
                    ++sec;
                    // The emission above escapes '"' and '\' as \" / \\ and
                    // '\n' as the two characters \n, and never emits an
                    // unescaped quote; the section value is closed with a bare
                    // '"' (NOT \", which would leave the string open and make
                    // the whole backup invalid JSON).
                    pending = "\"";
                    return true;
                }
                pending = "";
                pending.reserve((size_t)n * 2 + 1);
                for (int i = 0; i < n; ++i) {
                    const char c = (char)buf[i];
                    if (c == '"' || c == '\\') {
                        pending += '\\';
                        pending += c;
                    } else if (c == '\n') {
                        pending += "\\n";
                    } else if (c == '\r' || (unsigned char)c < 0x20) {
                        // drop CR/control characters (same as the old writer)
                    } else {
                        pending += c;
                    }
                }
                if (pending.length() > 0) {
                    return true;
                }
                // The whole chunk was control characters — read on.
            }
        }
        pending = "}\n";
        all_done = true;
        return true;
    }
};

void AdminApi::handleBackup(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    sendJsonStream(request, std::make_shared<BackupStream>());
}

// Restore: the request body was parsed incrementally by restoreFeed() while it
// arrived (see the top of this file) into /config/*.tmp files. Here we swap
// the completed sections into place and reboot so everything reloads cleanly.
void AdminApi::handleRestore(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        restoreReset();   // discard any temp files from an unauthenticated body
        return;
    }

    restoreFinishOpen();

    if (s_rest.ok_mask == 0) {
        restoreReset();
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"no restorable sections\"}");
        return;
    }

    bool any = false;
    for (int i = 0; i < kRestoreFileCount; ++i) {
        if (!(s_rest.ok_mask & (1UL << i))) {
            continue;
        }
        const RestoreFileDef &d = kRestoreFiles[i];
        if (LittleFS.exists(d.path)) {
            LittleFS.remove(d.path);
        }
        if (LittleFS.rename(d.tmp, d.path)) {
            any = true;
        } else {
            Serial.printf("[ADMIN] restore: rename failed for %s\n", d.path);
        }
    }
    restoreReset();   // removes any leftover tmp files

    if (!any) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"restore write failed\"}");
        return;
    }

    Serial.println(F("[ADMIN] restore complete — rebooting in 3 s"));
    request->send(200, "application/json",
                  "{\"ok\":true,\"message\":\"restored — rebooting\"}");
    // Defer the restart by 3 s so the JSON response is fully flushed to the
    // client before the chip goes down (poll() services this from loop()).
    m_reboot_at = millis() + 3000;
}

// ---------------------------------------------------------------------------
// Network / Hotspot Manager (Network Manager feature)
// ---------------------------------------------------------------------------
// A single shared Config instance is used for the runtime record so that the
// admin Network endpoints mutate/observe the SAME settings main.cpp loaded at
// boot. main.cpp's local cfg is a different object (it goes out of scope), so
// we load /config/network.json into our own copy here — once, lazily.
// Credentials are NEVER echoed back in plaintext (passwords masked).

static Config &netCfg()
{
    static Config s_cfg;
    static bool s_loaded = false;
    if (!s_loaded) {
        s_loaded = true;   // defaults if the file is missing — never retry
        s_cfg.load();      // LittleFS.begin() inside is idempotent
    }
    return s_cfg;
}

static const char *encTypeStr(uint8_t t)
{
    switch (t) {
        case 0:  return "Open";
        case 1:  return "WEP";
        case 2:  return "WPA";
        case 3:  return "WPA2";
        case 4:  return "WPA/WPA2";
        case 5:  return "WPS";
        case 6:  return "WPA3";
        case 7:  return "WPA2/WPA3";
        default: return "?";
    }
}

void AdminApi::handleNetworkStatus(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }

    const Config &cfg = netCfg();
    const bool sta = NetworkManager::instance().is_sta_connected();

    char sta_ssid[64] = "";
    char sta_ip[16] = "";
    int sta_rssi = 0;
    if (sta) {
        snprintf(sta_ssid, sizeof(sta_ssid), "%s", WiFi.SSID().c_str());
        snprintf(sta_ip, sizeof(sta_ip), "%s", WiFi.localIP().toString().c_str());
        sta_rssi = WiFi.RSSI();
    }

    // Passwords are NEVER returned — only the open/secured flag.
    // Collect the String-returning calls into locals first: keeping ~10
    // temporary String objects alive across one giant appendf() call was
    // most of the old 544-byte handler frame (admin handlers run on the
    // 4 KB cont stack).
    String s_gw, s_mask, s_dns, s_dns2;
    if (sta) {
        s_gw = WiFi.gatewayIP().toString();
        s_mask = WiFi.subnetMask().toString();
        s_dns = WiFi.dnsIP(0).toString();
        if (WiFi.dnsIP(1) != IPAddress(0, 0, 0, 0)) {
            s_dns2 = WiFi.dnsIP(1).toString();
        }
    }
    const String s_sta_mac = WiFi.macAddress();
    const String s_ap_ip = WiFi.softAPIP().toString();
    const String s_ap_mac = WiFi.softAPmacAddress();
    char esc[80];
    json_escape(sta_ssid, esc, sizeof(esc));
    // Configured LAN / DHCP pool / upstream static-IP settings (dotted).
    char cfg_ap_ip[16], cfg_gw[16], cfg_mask[16];
    char dhcp_start[16], dhcp_end[16];
    char sta_sip[16], sta_sgw[16], sta_smask[16], sta_sdns[16];
    ip4ToString(cfg.settings.ap_ip, cfg_ap_ip);
    ip4ToString(cfg.settings.ap_gw, cfg_gw);
    ip4ToString(cfg.settings.ap_mask, cfg_mask);
    ip4ToString(cfg.settings.dhcp_start_ip, dhcp_start);
    ip4ToString(cfg.settings.dhcp_end_ip, dhcp_end);
    ip4ToString(cfg.settings.sta_ip, sta_sip);
    ip4ToString(cfg.settings.sta_gw, sta_sgw);
    ip4ToString(cfg.settings.sta_mask, sta_smask);
    ip4ToString(cfg.settings.sta_dns, sta_sdns);
    const bool ap_up = NetworkManager::instance().is_ap_running();
    const char *live_ap = ap_up ? s_ap_ip.c_str() : cfg_ap_ip;
    const char *live_gw = ap_up ? s_ap_ip.c_str() : cfg_gw;
    ChunkedJson j;
    j.appendfP(PSTR("{\"ok\":true,\"sta_connected\":%s,\"sta_ssid\":\"%s\","
              "\"sta_ip\":\"%s\",\"sta_rssi\":%d,"
              "\"sta_gateway\":\"%s\",\"sta_subnet\":\"%s\",\"sta_dns\":\"%s\","
              "\"sta_dns2\":\"%s\",\"sta_mac\":\"%s\","),
              sta ? "true" : "false", esc, sta_ip, sta_rssi,
              s_gw.c_str(), s_mask.c_str(), s_dns.c_str(), s_dns2.c_str(),
              s_sta_mac.c_str());
    j.appendfP(PSTR("\"ap_ssid\":\"%s\",\"ap_ip\":\"%s\",\"ap_gateway\":\"%s\","
              "\"ap_subnet\":\"%s\",\"ap_open\":%s,\"ap_running\":%s,"
              "\"ap_clients\":%u,\"ap_channel\":%u,\"ap_max_clients\":%u,"
              "\"ap_mac\":\"%s\",\"channel\":%u,"
              "\"napt_active\":%s,\"dhcp_running\":%s,"
              "\"auto_connect\":%s,\"clock_policy\":\"%s\","),
              cfg.settings.ap_ssid, live_ap, live_gw, cfg_mask,
              cfg.settings.open_ap ? "true" : "false",
              NetworkManager::instance().is_ap_running() ? "true" : "false",
              (unsigned)WiFi.softAPgetStationNum(),
              (unsigned)cfg.settings.ap_channel,
              (unsigned)cfg.settings.ap_max_clients,
              s_ap_mac.c_str(),
              (unsigned)WiFi.channel(),
              NetworkManager::instance().is_napt_active() ? "true" : "false",
              (wifi_softap_dhcps_status() == DHCP_STARTED) ? "true" : "false",
              cfg.settings.auto_connect ? "true" : "false",
              cfg.settings.clock_deny ? "deny" : "allow");
    // Configured DHCP pool + full LAN + upstream static config.
    j.appendfP(PSTR("\"dhcp_start\":\"%s\",\"dhcp_end\":\"%s\","
              "\"ap_ip_octet\":%u,\"dhcp_start_octet\":%u,"
              "\"dhcp_end_octet\":%u,\"lan_public\":%s,"
              "\"sta_static\":%s,\"sta_static_ip\":\"%s\","
              "\"sta_static_gateway\":\"%s\",\"sta_static_subnet\":\"%s\","
              "\"sta_static_dns\":\"%s\",\"language\":\"%s\","
              "\"clock_valid\":%s,\"timezone\":\"Asia/Dhaka\"}\n"),
              dhcp_start, dhcp_end,
              (unsigned)cfg.settings.ap_ip[3],
              (unsigned)cfg.settings.dhcp_start_ip[3],
              (unsigned)cfg.settings.dhcp_end_ip[3],
              ip4IsPublicRange(cfg.settings.ap_ip) ? "true" : "false",
              cfg.settings.sta_static ? "true" : "false",
              sta_sip, sta_sgw, sta_smask, sta_sdns,
              appLanguage(),
              VoucherEngine::clockValid() ? "true" : "false");
    j.send(request);
}

// ---------------------------------------------------------------------------
// WiFi scan — suspend-safe state machine.
//
// WiFi.scanNetworks() (sync) calls esp_suspend() internally, which MUST NOT
// run inside an async-web-server request handler (it hangs the box / trips
// the WDT — observed as connection resets on POST /admin/api/wifi-scan).
// Instead:
//   POST /admin/api/wifi-scan  -> arm the scan, reply 202 immediately.
//   poll() (loop/task context) -> starts the ASYNC scan when armed, and once
//                                 it completes snapshots the results.
//   GET  /admin/api/wifi-scan  -> reports {state, count, networks[]}.
// ---------------------------------------------------------------------------

void AdminApi::startScanRequest()
{
    // Only one scan at a time; re-arming after a finished scan is allowed
    // (SCAN_READY previously blocked all later scans until reboot).
    if (m_scan_state == SCAN_IDLE || m_scan_state == SCAN_READY) {
        freeScanRecs();       // drop the previous snapshot before scanning
        m_scan_count = 0;
        m_scan_retries = 0;
        m_scan_state = SCAN_REQUESTED;
    }
}

void AdminApi::pollScan()
{
    // Drop scan snapshots once they are stale so their heap buffer returns
    // to the pool when the admin page is not showing scan results.
    if (m_scan_state == SCAN_READY && m_scan_expire_at != 0 &&
        (int32_t)(millis() - m_scan_expire_at) >= 0) {
        freeScanRecs();
        m_scan_state = SCAN_IDLE;
    }

    switch (m_scan_state) {
        case SCAN_IDLE:
        case SCAN_READY:
            return;   // nothing to do

        case SCAN_REQUESTED: {
            // Task context (loop) — esp_suspend/async scan is safe here.
            // Kick off the async scan; it returns immediately with RUNNING.
            WiFi.scanNetworksAsync([](int) {});
            m_scan_state = SCAN_RUNNING;
            m_scan_started_at = millis();
            if (m_scan_started_at == 0) m_scan_started_at = 1;
            Serial.println(F("[NET] async wifi-scan started"));
            return;
        }

        case SCAN_RUNNING: {
            // scanComplete(): -2 not triggered/failed, -1 running, >=0 done.
            const int8_t done = WiFi.scanComplete();
            const bool timed_out =
                (uint32_t)(millis() - m_scan_started_at) >= SCAN_TIMEOUT_MS;
            // Empty or refused scans happen sporadically on the ESP8266 (the
            // radio may abort a scan while the SoftAP is serving clients, or
            // the SDK can fail to start one). Retry once automatically instead
            // of reporting "0 network(s) found" on the first hiccup.
            if ((done == WIFI_SCAN_FAILED || done == 0) && !timed_out &&
                m_scan_retries < SCAN_MAX_RETRIES) {
                ++m_scan_retries;
                Serial.printf("[NET] wifi-scan empty/failed (%d) — retry %u\n",
                              (int)done, (unsigned)m_scan_retries);
                WiFi.scanDelete();
                WiFi.scanNetworksAsync([](int) {});
                m_scan_started_at = millis();
                if (m_scan_started_at == 0) m_scan_started_at = 1;
                return;
            }
            if (done == WIFI_SCAN_RUNNING && !timed_out) {
                return;   // still running — check again next poll
            }
            if (done < 0 || timed_out) {
                // Failed to start, or never completed: return to idle so the
                // UI can report the failure and let the user retry (instead of
                // being stuck in "scanning" forever).
                WiFi.scanDelete();
                m_scan_count = 0;
                m_scan_state = SCAN_IDLE;
                Serial.printf("[NET] async wifi-scan failed (%d%s)\n",
                              (int)done, timed_out ? ", timeout" : "");
                return;
            }
            // Snapshot up to SCAN_MAX results into a transient heap table.
            const int16_t found = done;
            freeScanRecs();
            ScanEntry *recs = (ScanEntry *)calloc(SCAN_MAX, sizeof(ScanEntry));
            uint8_t count = 0;
            if (recs) {
                for (int16_t i = 0; i < found && count < SCAN_MAX; ++i) {
                    const String ssid = WiFi.SSID(i);
                    if (ssid.length() == 0) {
                        continue;   // skip hidden/empty
                    }
                    snprintf(recs[count].bssid, sizeof(recs[count].bssid),
                             "%s", WiFi.BSSIDstr(i).c_str());
                    snprintf(recs[count].ssid, sizeof(recs[count].ssid),
                             "%s", ssid.c_str());
                    recs[count].channel = WiFi.channel(i);
                    recs[count].rssi = WiFi.RSSI(i);
                    recs[count].enc = WiFi.encryptionType(i);
                    ++count;
                }
                // Sort descending by RSSI (insertion sort — tiny counts).
                for (int16_t i = 1; i < count; ++i) {
                    ScanEntry key = recs[i];
                    int16_t j = i - 1;
                    while (j >= 0 && recs[j].rssi < key.rssi) {
                        recs[j + 1] = recs[j];
                        --j;
                    }
                    recs[j + 1] = key;
                }
                m_scan_recs = recs;
            }
            m_scan_count = count;
            m_scan_expire_at = millis() + SCAN_TTL_MS;
            WiFi.scanDelete();
            m_scan_state = SCAN_READY;
            Serial.printf("[NET] async wifi-scan done: %u network(s)\n",
                          (unsigned)count);
            return;
        }
    }
}

// GET /admin/api/wifi-scan — report scan state / results.
void AdminApi::handleNetworkScan(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }

    const char *state =
        (m_scan_state == SCAN_READY)   ? "ready" :
        (m_scan_state == SCAN_RUNNING) ? "scanning" :
        (m_scan_state == SCAN_REQUESTED) ? "starting" : "idle";

    // Chunked/growable heap buffer (freed when the response completes) —
    // same pattern as handleStatus. The 20 records × ~80 B are added one by
    // one so no large static BSS is needed.
    ChunkedJson j;
    j.appendf("{\"ok\":true,\"state\":\"%s\",\"count\":%u,\"networks\":[",
              state, (unsigned)m_scan_count);
    if (m_scan_state == SCAN_READY && m_scan_recs) {
        for (uint8_t i = 0; i < m_scan_count; ++i) {
            char esc[80];
            json_escape(m_scan_recs[i].ssid, esc, sizeof(esc));
            j.appendf("%s{\"bssid\":\"%s\",\"ssid\":\"%s\",\"channel\":%d,"
                      "\"rssi\":%d,\"encryption\":\"%s\"}",
                      i == 0 ? "" : ",",
                      m_scan_recs[i].bssid, esc,
                      (int)m_scan_recs[i].channel,
                      (int)m_scan_recs[i].rssi,
                      encTypeStr(m_scan_recs[i].enc));
        }
    }
    j.appendf("]}\n");
    j.send(request);
}

// POST /admin/api/network/test — arm a NON-BLOCKING STA credential test.
// The old implementation ran an 8 s delay() poll loop inside this request
// handler. Request handlers execute in the SDK SYS context, where
// delay()/esp_suspend() is illegal — testing the connection crashed the chip
// (Exception 9 inside the watchdog timer code, epc1=wdt_feed). Now the
// handler only stores the test credentials (never persisted) and replies 202;
// pollNetTest() in loop() drives the test and GET /admin/api/network/test
// reports the result.
void AdminApi::handleNetworkTest(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    if (m_nettest_state == NETTEST_REQUESTED ||
        m_nettest_state == NETTEST_RUNNING ||
        m_nettest_state == NETTEST_RESTORE) {
        // Already running — let the caller poll GET for the result.
        request->send(200, "application/json",
                      "{\"ok\":true,\"state\":\"testing\"}");
        return;
    }

    if (!request->hasParam("ssid", true)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing ssid\"}");
        return;
    }
    const String ssid = request->getParam("ssid", true)->value();
    String psk = "";
    if (request->hasParam("psk", true)) {
        psk = request->getParam("psk", true)->value();
    }

    if (ssid.length() == 0 || ssid.length() >= 64) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"invalid ssid\"}");
        return;
    }
    if (psk.length() >= 64) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"invalid psk\"}");
        return;
    }

    snprintf(m_nettest_ssid, sizeof(m_nettest_ssid), "%s", ssid.c_str());
    snprintf(m_nettest_psk, sizeof(m_nettest_psk), "%s", psk.c_str());
    m_nettest_begun = false;
    m_nettest_ok = false;
    m_nettest_waited_ms = 0;
    m_nettest_status = 0;
    m_nettest_at = millis();
    if (m_nettest_at == 0) m_nettest_at = 1;
    m_nettest_state = NETTEST_REQUESTED;

    Serial.printf("[NET] test STA connect to '%s' (not saved)\n",
                  m_nettest_ssid);
    request->send(202, "application/json",
                  "{\"ok\":true,\"state\":\"testing\"}");
}

// GET /admin/api/network/test — current state / result of the async test.
void AdminApi::handleNetworkTestStatus(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    char json[224];
    if (m_nettest_state == NETTEST_DONE) {
        if (m_nettest_ok) {
            snprintf(json, sizeof(json),
                     "{\"ok\":true,\"state\":\"done\",\"success\":true,"
                     "\"message\":\"Connection successful!\","
                     "\"waited_ms\":%lu,\"status_code\":%d}",
                     (unsigned long)m_nettest_waited_ms, m_nettest_status);
        } else {
            snprintf(json, sizeof(json),
                     "{\"ok\":false,\"state\":\"done\",\"success\":false,"
                     "\"error\":\"Timed out\",\"waited_ms\":%lu,"
                     "\"status_code\":%d}",
                     (unsigned long)m_nettest_waited_ms, m_nettest_status);
        }
    } else if (m_nettest_state == NETTEST_IDLE) {
        snprintf(json, sizeof(json),
                 "{\"ok\":false,\"state\":\"idle\","
                 "\"error\":\"no test running\"}");
    } else {
        snprintf(json, sizeof(json),
                 "{\"ok\":true,\"state\":\"testing\",\"waited_ms\":%lu}",
                 (unsigned long)m_nettest_waited_ms);
    }
    request->send(200, "application/json", json);
}

// Advance the "Test connection" state machine (called from loop()).
void AdminApi::pollNetTest()
{
    NetworkManager &nm = NetworkManager::instance();
    Config &cfg = netCfg();
    const uint32_t now = millis();

    switch (m_nettest_state) {
        case NETTEST_REQUESTED: {
            // Pause the 5 s auto-reconnect loop while the test owns the STA
            // state, and suppress the SDK's own auto-reconnect so a failed
            // test cannot leave a half-open attempt in the background.
            m_nettest_auto_on = nm.auto_reconnect_enabled();
            nm.set_auto_reconnect(false);
            WiFi.setAutoReconnect(false);
            nm.set_sta_credentials(m_nettest_ssid, m_nettest_psk);
            // Force DHCP for the probe (even when the saved upstream uses a
            // static IP) — the test only validates SSID/password.
            nm.set_sta_static(false, nullptr, nullptr, nullptr, nullptr);
            // Drop the old STA link only; the SoftAP (customer hotspot) and
            // the admin HTTP session stay up.
            WiFi.disconnect();
            m_nettest_at = now ? now : 1;
            m_nettest_state = NETTEST_RUNNING;
            return;
        }
        case NETTEST_RUNNING: {
            if (!m_nettest_begun) {
                // Give the disconnect ~100 ms to settle before connecting.
                if ((uint32_t)(now - m_nettest_at) < 100UL) {
                    return;
                }
                WiFi.begin(m_nettest_ssid, m_nettest_psk);
                m_nettest_begun = true;
                m_nettest_at = now ? now : 1;
                return;
            }
            const uint32_t waited = (uint32_t)(now - m_nettest_at);
            m_nettest_waited_ms = waited;
            const bool connected_now = (WiFi.status() == WL_CONNECTED);
            if (!connected_now && waited < NETTEST_TIMEOUT_MS) {
                return;
            }
            m_nettest_ok = connected_now;
            m_nettest_status = (int)WiFi.status();
            if (connected_now) {
                Serial.printf("[NET] test connect to '%s' SUCCESS (%u ms)\n",
                              m_nettest_ssid, (unsigned)waited);
            } else {
                Serial.printf("[NET] test connect to '%s' FAILED (timeout)\n",
                              m_nettest_ssid);
            }
            // The test never persists anything: restore the saved in-memory
            // credentials/static config and drop the probe link now. The
            // re-link to the saved upstream happens ~80 ms later.
            nm.set_sta_credentials(cfg.settings.sta_ssid, cfg.settings.sta_psk);
            nm.set_sta_static(cfg.settings.sta_static, cfg.settings.sta_ip,
                              cfg.settings.sta_gw, cfg.settings.sta_mask,
                              cfg.settings.sta_dns);
            WiFi.disconnect(false, true);
            m_nettest_state = NETTEST_RESTORE;
            m_nettest_at = now ? now : 1;
            return;
        }
        case NETTEST_RESTORE: {
            if ((uint32_t)(now - m_nettest_at) < 80UL) {
                return;
            }
            WiFi.setAutoReconnect(m_nettest_auto_on);
            nm.set_auto_reconnect(m_nettest_auto_on);
            if (strlen(cfg.settings.sta_ssid) > 0) {
                nm.reconnectNow();   // applies the saved DHCP/static config
            }
            m_nettest_state = NETTEST_DONE;
            return;
        }
        default:
            return;
    }
}

void AdminApi::handleNetworkSave(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }

    if (!request->hasParam("ssid", true)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing ssid\"}");
        return;
    }
    const String ssid = request->getParam("ssid", true)->value();
    String psk = "";
    if (request->hasParam("psk", true)) {
        psk = request->getParam("psk", true)->value();
    }
    bool reconnect = false;
    if (request->hasParam("reconnect", true)) {
        const String rv = request->getParam("reconnect", true)->value();
        reconnect = (rv == "yes" || rv == "1" || rv == "true");
    }

    // Brick prevention: never save an empty SSID.
    if (ssid.length() == 0 || ssid.length() >= 64) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"invalid ssid\"}");
        return;
    }
    if (psk.length() >= 64) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"invalid psk\"}");
        return;
    }
    if (!wifiCredOk(ssid, false) || !wifiCredOk(psk, true)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"SSID/password must be "
                      "printable ASCII (2.4 GHz SSID only)\"}");
        return;
    }

    Config &cfg = netCfg();
    NetworkSettings *prev = (NetworkSettings *)malloc(sizeof(NetworkSettings));
    NetworkSettings *next = (NetworkSettings *)malloc(sizeof(NetworkSettings));
    if (!prev || !next) {
        free(prev);
        free(next);
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"low memory\"}");
        return;
    }
    HeapGuard prev_guard(prev);
    HeapGuard next_guard(next);
    *prev = cfg.settings;
    *next = *prev;

    // Optional upstream static-IP configuration. Fields not present keep
    // their current values; "sta_static" toggles DHCP vs static.
    auto parseIpField = [&](const char *name, uint8_t dst[4],
                            const char *errmsg) -> bool {
        if (!request->hasParam(name, true)) {
            return true;
        }
        const String v = request->getParam(name, true)->value();
        if (!ip4FromString(v.c_str(), dst)) {
            char body[192];
            char esc[120];
            json_escape(errmsg, esc, sizeof(esc));
            snprintf(body, sizeof(body),
                     "{\"ok\":false,\"error\":\"%s\"}", esc);
            request->send(400, "application/json", body);
            return false;
        }
        return true;
    };
    if (request->hasParam("sta_static", true)) {
        const String v = request->getParam("sta_static", true)->value();
        next->sta_static = (v == "1" || v == "true" || v == "on" || v == "yes");
    }
    if (!parseIpField("sta_ip", next->sta_ip,
                      "invalid upstream static IP (use a.b.c.d)") ||
        !parseIpField("sta_gateway", next->sta_gw,
                      "invalid upstream static gateway (use a.b.c.d)") ||
        !parseIpField("sta_subnet", next->sta_mask,
                      "invalid upstream static subnet mask (use a.b.c.d)") ||
        !parseIpField("sta_dns", next->sta_dns,
                      "invalid upstream static DNS (use a.b.c.d; 0.0.0.0 = gateway)")) {
        return;
    }
    snprintf(next->sta_ssid, sizeof(next->sta_ssid), "%s", ssid.c_str());
    snprintf(next->sta_psk, sizeof(next->sta_psk), "%s", psk.c_str());

    char verr[120];
    if (!networkSettingsValidate(*next, verr, sizeof(verr))) {
        char body[240];
        char esc[140];
        json_escape(verr, esc, sizeof(esc));
        snprintf(body, sizeof(body),
                 "{\"ok\":false,\"error\":\"%s\"}", esc);
        request->send(400, "application/json", body);
        return;
    }

    const bool sta_changed =
        strcmp(prev->sta_ssid, next->sta_ssid) != 0 ||
        strcmp(prev->sta_psk, next->sta_psk) != 0 ||
        prev->sta_static != next->sta_static ||
        memcmp(prev->sta_ip, next->sta_ip, 4) != 0 ||
        memcmp(prev->sta_gw, next->sta_gw, 4) != 0 ||
        memcmp(prev->sta_mask, next->sta_mask, 4) != 0 ||
        memcmp(prev->sta_dns, next->sta_dns, 4) != 0;

    cfg.settings = *next;
    if (!cfg.save()) {
        cfg.settings = *prev;
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"save failed\"}");
        return;
    }
    NetworkManager &nm = NetworkManager::instance();
    nm.set_sta_credentials(cfg.settings.sta_ssid, cfg.settings.sta_psk);
    nm.set_sta_static(cfg.settings.sta_static, cfg.settings.sta_ip,
                      cfg.settings.sta_gw, cfg.settings.sta_mask,
                      cfg.settings.sta_dns);

    bool apply_scheduled = false;
    if (reconnect && sta_changed) {
        // Defer the reconnect so this HTTP reply is flushed first.
        m_sta_apply_at = millis() + 500UL;
        if (m_sta_apply_at == 0) m_sta_apply_at = 1;
        apply_scheduled = true;
    }

    const char *mode = cfg.settings.sta_static ? "static" : "dhcp";
    Serial.printf("[NET] STA credentials saved (ssid='%s', ip=%s, "
                  "apply_scheduled=%s)\n",
                  ssid.c_str(), mode, apply_scheduled ? "yes" : "no");

    char esc[80];
    json_escape(cfg.settings.sta_ssid, esc, sizeof(esc));
    char body[224];
    snprintf(body, sizeof(body),
             "{\"ok\":true,\"saved\":{\"sta_ssid\":\"%s\",\"sta_static\":%s},"
             "\"reconnected\":%s,\"apply_scheduled\":%s}",
             esc, cfg.settings.sta_static ? "true" : "false",
             apply_scheduled ? "true" : "false",
             apply_scheduled ? "true" : "false");
    request->send(200, "application/json", body);
}

void AdminApi::handleHotspotChange(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }

    if (!request->hasParam("ap_ssid", true)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing ap_ssid\"}");
        return;
    }
    const String ap_ssid = request->getParam("ap_ssid", true)->value();
    String ap_psk = "";
    if (request->hasParam("ap_psk", true)) {
        ap_psk = request->getParam("ap_psk", true)->value();
    }
    bool open_net = true;
    if (request->hasParam("open", true)) {
        const String v = request->getParam("open", true)->value();
        open_net = (v == "true" || v == "1");
    }

    // Brick prevention: never save an empty SSID.
    if (ap_ssid.length() == 0 || ap_ssid.length() >= 32) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"invalid ap_ssid\"}");
        return;
    }
    if (!wifiCredOk(ap_ssid, false)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"ap_ssid must be printable "
                      "ASCII\"}");
        return;
    }
    // A secured AP needs a password of at least 8 chars.
    if (!open_net && (ap_psk.length() < 8 || ap_psk.length() >= 32)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"password must be 8-32 chars\"}");
        return;
    }
    if (!wifiCredOk(ap_psk, true)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"ap_psk must be printable "
                      "ASCII\"}");
        return;
    }

    // Optional hotspot options: Wi-Fi channel (1-13) and max clients (1-4).
    // Note: in STA+AP mode the radio follows the STA channel; the configured
    // channel applies when the STA link is down / AP-only.
    const Config &prev_cfg = netCfg();
    uint8_t channel = prev_cfg.settings.ap_channel;
    uint8_t max_clients = prev_cfg.settings.ap_max_clients;
    if (request->hasParam("channel", true)) {
        const int ch = request->getParam("channel", true)->value().toInt();
        if (ch < 1 || ch > 13) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"channel must be 1-13\"}");
            return;
        }
        channel = (uint8_t)ch;
    }
    if (request->hasParam("max_clients", true)) {
        const int mc = request->getParam("max_clients", true)->value().toInt();
        if (mc < 1 || mc > 4) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"max_clients must be 1-4 (ESP8266 SoftAP limit)\"}");
            return;
        }
        max_clients = (uint8_t)mc;
    }

    Config &cfg = netCfg();
    cfg.set_ap(ap_ssid.c_str(), ap_psk.c_str(), open_net);
    cfg.set_ap_options(channel, max_clients);
    if (!cfg.save()) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"save failed\"}");
        return;
    }
    NetworkManager &nm = NetworkManager::instance();
    nm.set_ap_credentials(cfg.settings.ap_ssid, cfg.settings.ap_psk,
                          cfg.settings.open_ap);
    nm.set_ap_options(cfg.settings.ap_channel, cfg.settings.ap_max_clients);

    // Restart the SoftAP with the new credentials/options AFTER this reply has
    // been flushed. Restarting the AP synchronously would drop the admin's
    // Wi-Fi connection (and cut this TCP stream) before the JSON response
    // reaches the browser — the client would think the save failed while the
    // new WPA2 credentials are already active. poll() performs the restart
    // ~1.2 s from now (and does NOT touch the STA uplink, so internet
    // passthrough stays intact while customers briefly reconnect).
    const uint32_t now_ms = millis();
    m_ap_toggle_on = true;
    m_ap_toggle_at = now_ms + 1200UL;
    if (m_ap_toggle_at == 0) {
        m_ap_toggle_at = 1;
    }
    Serial.printf("[NET] SoftAP '%s' (%s) ch=%u max=%u — restart scheduled\n",
                  ap_ssid.c_str(), open_net ? "OPEN" : "WPA2",
                  (unsigned)channel, (unsigned)max_clients);

    char esc[80];
    json_escape(cfg.settings.ap_ssid, esc, sizeof(esc));
    ChunkedJson j;
    j.appendfP(PSTR("{\"ok\":true,\"new_ap_ssid\":\"%s\",\"ap_ip\":\"%s\","
              "\"channel\":%u,\"max_clients\":%u,"
              "\"open_ap\":%s,\"password_mode\":%s,\"restarting\":true}"),
              esc, WiFi.softAPIP().toString().c_str(),
              (unsigned)channel, (unsigned)max_clients,
              open_net ? "true" : "false",
              open_net ? "false" : "true");
    j.send(request);
}

// ---------------------------------------------------------------------------
// Captive portal settings / system settings / storage (Prompt.md §§4.2, 5, 12)
// ---------------------------------------------------------------------------

void AdminApi::handlePortalGet(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    const PortalSettings &s = PortalManager::instance().settings();
    ChunkedJson j;
    char esc[340];
    j.appendf("{\"ok\":true,\"title\":\"");
    json_escape(s.title, esc, sizeof(esc));
    j.appendf("%s\",\"subtitle\":\"", esc);
    json_escape(s.subtitle, esc, sizeof(esc));
    j.appendf("%s\",\"welcome\":\"", esc);
    json_escape(s.welcome, esc, sizeof(esc));
    j.appendf("%s\",\"support\":\"", esc);
    json_escape(s.support, esc, sizeof(esc));
    j.appendf("%s\",\"terms\":\"", esc);
    json_escape(s.terms, esc, sizeof(esc));
    j.appendf("%s\",\"language\":\"%s\",\"free_trial_min\":%u,", esc, appLanguage(),
              (unsigned)s.free_trial_min);
    j.appendf("\"custom_enabled\":%s,\"custom_label\":\"",
              s.custom_enabled ? "true" : "false");
    json_escape(s.custom_label, esc, sizeof(esc));
    j.appendf("%s\",\"custom_url\":\"", esc);
    json_escape(s.custom_url, esc, sizeof(esc));
    j.appendf("%s\",\"custom_desc\":\"", esc);
    json_escape(s.custom_desc, esc, sizeof(esc));
    j.appendf("%s\"}\n", esc);
    j.send(request);
}

void AdminApi::handlePortalSet(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    // Low-heap guard: this handler needs a ~430 B heap scratch copy plus
    // LittleFS write buffers and the response object. Fail with a real error
    // (instead of being aborted mid-request when the heap runs out) when the
    // margin is clearly too small. NOTE: ESPAsyncWebServer has already parsed
    // the form-encoded body into ~1.5 KB of parameter Strings before we run,
    // so a normal save shows only ~2.5 KB free here even on an idle device
    // (post-init ~4.3 KB free, minus ~1.6 KB NAPT-64, minus the params).
    if (ESP.getFreeHeap() < 2000) {
        Serial.printf_P(PSTR("[ADMIN] portal save deferred: low heap (%u)\n"),
                        (unsigned)ESP.getFreeHeap());
        request->send(503, "application/json",
                      "{\"ok\":false,\"error\":\"low memory on device — "
                      "please retry\"}");
        return;
    }
    // Partial updates supported: fields not present keep their current text.
    // Heap, not stack: PortalSettings is ~430 bytes (4 KB cont stack).
    PortalSettings *next =
        (PortalSettings *)calloc(1, sizeof(PortalSettings));
    if (!next) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"low memory\"}");
        return;
    }
    HeapGuard next_guard(next);
    const PortalSettings &cur = PortalManager::instance().settings();
    snprintf(next->title, sizeof(next->title), "%s", cur.title);
    snprintf(next->subtitle, sizeof(next->subtitle), "%s", cur.subtitle);
    snprintf(next->welcome, sizeof(next->welcome), "%s", cur.welcome);
    snprintf(next->support, sizeof(next->support), "%s", cur.support);
    snprintf(next->terms, sizeof(next->terms), "%s", cur.terms);
    snprintf(next->custom_label, sizeof(next->custom_label), "%s",
             cur.custom_label);
    snprintf(next->custom_url, sizeof(next->custom_url), "%s", cur.custom_url);
    snprintf(next->custom_desc, sizeof(next->custom_desc), "%s",
             cur.custom_desc);
    next->custom_enabled = cur.custom_enabled;
    next->free_trial_min = cur.free_trial_min;

    // Bind to the parameter's existing value (const ref — no String copy).
    auto field = [&](const char *name, char *dst, size_t sz) -> int {
        if (!request->hasParam(name, true)) return 0;   // absent = keep
        const String &v = request->getParam(name, true)->value();
        if (v.length() >= sz) return -1;                 // too long
        memcpy(dst, v.c_str(), v.length());
        dst[v.length()] = '\0';
        return 1;
    };
    if (field("title", next->title, sizeof(next->title)) < 0 ||
        field("subtitle", next->subtitle, sizeof(next->subtitle)) < 0 ||
        field("welcome", next->welcome, sizeof(next->welcome)) < 0 ||
        field("support", next->support, sizeof(next->support)) < 0 ||
        field("terms", next->terms, sizeof(next->terms)) < 0 ||
        field("custom_label", next->custom_label,
              sizeof(next->custom_label)) < 0 ||
        field("custom_url", next->custom_url, sizeof(next->custom_url)) < 0 ||
        field("custom_desc", next->custom_desc,
              sizeof(next->custom_desc)) < 0) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"text too long\"}");
        return;
    }
    if (request->hasParam("custom_enabled", true)) {
        const String &cv = request->getParam("custom_enabled", true)->value();
        next->custom_enabled =
            (cv.equalsIgnoreCase("1") || cv.equalsIgnoreCase("true") ||
             cv.equalsIgnoreCase("yes") || cv.equalsIgnoreCase("on"));
    }
    // Free payment-trial duration in minutes (whole number 1..120).
    if (request->hasParam("free_trial_min", true)) {
        const String &fv = request->getParam("free_trial_min", true)->value();
        bool ok_num = fv.length() > 0 && fv.length() <= 4;
        for (size_t i = 0; ok_num && i < fv.length(); ++i) {
            const char c = fv.charAt(i);
            if (c < '0' || c > '9') ok_num = false;
        }
        const unsigned long mins = ok_num ? strtoul(fv.c_str(), nullptr, 10) : 0;
        if (!ok_num || !PortalManager::freeTrialMinutesValid(mins)) {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"free trial minutes "
                          "must be 1-120\"}");
            return;
        }
        next->free_trial_min = (uint16_t)mins;
    }
    // Normalise/validate the optional custom link URL: trim, add https://
    // when no scheme was typed, require http(s), no spaces.
    {
        char *u = next->custom_url;
        const size_t cap = sizeof(next->custom_url);
        size_t ulen = strlen(u);
        size_t s0 = 0;
        while (s0 < ulen && (u[s0] == ' ' || u[s0] == '\t')) ++s0;
        while (ulen > s0 && (u[ulen - 1] == ' ' || u[ulen - 1] == '\t')) --ulen;
        if (s0 > 0) memmove(u, u + s0, ulen - s0);
        u[ulen - s0] = '\0';
        if (u[0] != '\0') {
            // Accept an explicit http:// or https:// URL, or a bare host/path
            // (gets https:// prepended). Any other scheme (javascript:,
            // data:, mailto:, tel:) is rejected rather than silently mangled.
            const char *colon = strchr(u, ':');
            const char *slash = strchr(u, '/');
            const bool has_sep = (colon && (!slash || colon < slash));
            const bool has_scheme = has_sep && colon[1] == '/' &&
                                    colon[2] == '/';
            if (!has_scheme) {
                if (has_sep) {
                    request->send(400, "application/json",
                                  "{\"ok\":false,\"error\":\"link must be a "
                                  "valid http:// or https:// URL without "
                                  "spaces\"}");
                    return;
                }
                const size_t n = strlen(u);
                if (n + 8 >= cap) {
                    request->send(400, "application/json",
                                  "{\"ok\":false,\"error\":\"link too long\"}");
                    return;
                }
                memmove(u + 8, u, n + 1);
                memcpy(u, "https://", 8);
            }
            for (char *p = u; *p && *p != ':'; ++p) {
                if (*p >= 'A' && *p <= 'Z') *p = (char)(*p - 'A' + 'a');
            }
            const bool http = (strncmp(u, "http://", 7) == 0) ||
                              (strncmp(u, "https://", 8) == 0);
            const char *host = (strncmp(u, "https://", 8) == 0) ? u + 8
                              : (http ? u + 7 : u);
            if (!http || *host == '\0' || *host == '/' || *host == ':' ||
                *host == '?' || strchr(u, ' ') != nullptr ||
                strchr(u, '\t') != nullptr) {
                request->send(400, "application/json",
                              "{\"ok\":false,\"error\":\"link must be a valid "
                              "http:// or https:// URL without spaces\"}");
                return;
            }
        }
    }
    if (next->custom_enabled &&
        (next->custom_label[0] == '\0' || next->custom_url[0] == '\0')) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"button name and link are "
                      "required when the custom button is enabled\"}");
        return;
    }
    if (next->title[0] == '\0') {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"title is required\"}");
        return;
    }
    // Optional language selector (Settings → Language): "en" or "bn".
    // Compare in place (no String copy in the low-heap save path).
    const char *want_lang = nullptr;
    if (request->hasParam("language", true)) {
        const String &lv = request->getParam("language", true)->value();
        if (lv.equalsIgnoreCase("en")) {
            want_lang = "en";
        } else if (lv.equalsIgnoreCase("bn")) {
            want_lang = "bn";
        } else {
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"language must be en or bn\"}");
            return;
        }
    }
    if (!PortalManager::instance().save(*next)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"text contains unsupported "
                      "characters (quotes, backslashes or control chars)\"}");
        return;
    }
    if (want_lang) {
        Config &cfg = netCfg();
        const char *cur = (strcmp(cfg.settings.language, "bn") == 0) ? "bn" : "en";
        if (strcmp(cur, want_lang) != 0) {
            char prev_lang[8];
            snprintf(prev_lang, sizeof(prev_lang), "%s", cfg.settings.language);
            cfg.set_language(want_lang);
            if (!cfg.save()) {
                snprintf(cfg.settings.language, sizeof(cfg.settings.language),
                         "%s", prev_lang);
                setAppLanguage(prev_lang);
                request->send(500, "application/json",
                              "{\"ok\":false,\"error\":\"language save failed\"}");
                return;
            }
            Serial.printf("[ADMIN] language set to '%s'\n", want_lang);
        }
    }
    char resp[64];
    snprintf(resp, sizeof(resp), "{\"ok\":true,\"language\":\"%s\"}",
             appLanguage());
    request->send(200, "application/json", resp);
}

void AdminApi::handleSettingsGet(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    const Config &cfg = netCfg();
    const NetworkSettings &s = cfg.settings;
    char ip_ap[16], ip_gw[16], ip_mask[16], ip_ds[16], ip_de[16];
    char ip_sip[16], ip_sgw[16], ip_smask[16], ip_sdns[16];
    ip4ToString(s.ap_ip, ip_ap);
    ip4ToString(s.ap_gw, ip_gw);
    ip4ToString(s.ap_mask, ip_mask);
    ip4ToString(s.dhcp_start_ip, ip_ds);
    ip4ToString(s.dhcp_end_ip, ip_de);
    ip4ToString(s.sta_ip, ip_sip);
    ip4ToString(s.sta_gw, ip_sgw);
    ip4ToString(s.sta_mask, ip_smask);
    ip4ToString(s.sta_dns, ip_sdns);
    ChunkedJson j;
    j.appendfP(PSTR("{\"ok\":true,\"hotspot_enabled\":%s,\"hotspot_running\":%s,"
              "\"auto_connect\":%s,\"clock_policy\":\"%s\","
              "\"ap_channel\":%u,\"ap_max_clients\":%u,"
              "\"ap_ip\":\"%s\",\"ap_gateway\":\"%s\",\"ap_subnet\":\"%s\","
              "\"dhcp_start\":\"%s\",\"dhcp_end\":\"%s\","
              "\"ap_ip_octet\":%u,\"dhcp_start_octet\":%u,"
              "\"dhcp_end_octet\":%u,\"lan_public\":%s,"
              "\"sta_static\":%s,\"sta_static_ip\":\"%s\","
              "\"sta_static_gateway\":\"%s\",\"sta_static_subnet\":\"%s\","
              "\"sta_static_dns\":\"%s\",\"language\":\"%s\","
              "\"timezone\":\"Asia/Dhaka\",\"clock_valid\":%s,"
              "\"sta_configured\":%s,\"backup_schema_version\":2}\n"),
              s.hotspot_enabled ? "true" : "false",
              NetworkManager::instance().is_ap_running() ? "true" : "false",
              s.auto_connect ? "true" : "false",
              s.clock_deny ? "deny" : "allow",
              (unsigned)s.ap_channel, (unsigned)s.ap_max_clients,
              ip_ap, ip_gw, ip_mask, ip_ds, ip_de,
              (unsigned)s.ap_ip[3], (unsigned)s.dhcp_start_ip[3],
              (unsigned)s.dhcp_end_ip[3],
              ip4IsPublicRange(s.ap_ip) ? "true" : "false",
              s.sta_static ? "true" : "false",
              ip_sip, ip_sgw, ip_smask, ip_sdns,
              appLanguage(),
              VoucherEngine::clockValid() ? "true" : "false",
              strlen(s.sta_ssid) > 0 ? "true" : "false");
    j.send(request);
}

void AdminApi::handleSettingsSet(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }

    // Heap copy-on-write (no two NetworkSettings on the 4 KB cont stack).
    NetworkSettings *prev =
        (NetworkSettings *)malloc(sizeof(NetworkSettings));
    NetworkSettings *next =
        (NetworkSettings *)malloc(sizeof(NetworkSettings));
    if (!prev || !next) {
        free(prev);
        free(next);
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"low memory\"}");
        return;
    }
    HeapGuard prev_guard(prev);
    HeapGuard next_guard(next);
    *prev = netCfg().settings;
    *next = *prev;

    auto sendErr = [&](int code, const char *msg) {
        char body[240];
        char esc[180];
        json_escape(msg, esc, sizeof(esc));
        snprintf(body, sizeof(body), "{\"ok\":false,\"error\":\"%s\"}", esc);
        request->send(code, "application/json", body);
    };

    auto getBool = [&](const char *name, bool &dst) {
        if (!request->hasParam(name, true)) return;
        const String v = request->getParam(name, true)->value();
        dst = (v == "1" || v == "true" || v == "on" || v == "yes");
    };
    getBool("hotspot_enabled", next->hotspot_enabled);
    getBool("auto_connect", next->auto_connect);
    getBool("sta_static", next->sta_static);

    if (request->hasParam("clock_policy", true)) {
        String v = request->getParam("clock_policy", true)->value();
        v.toLowerCase();
        if (v == "deny" || v == "allow") {
            next->clock_deny = (v == "deny");
        } else {
            sendErr(400, "clock_policy must be allow or deny");
            return;
        }
    }
    if (request->hasParam("language", true)) {
        String v = request->getParam("language", true)->value();
        v.toLowerCase();
        if (v != "en" && v != "bn") {
            sendErr(400, "language must be en or bn");
            return;
        }
        snprintf(next->language, sizeof(next->language), "%s", v.c_str());
    }

    auto getOctet = [&](const char *name, uint8_t &dst, int lo, int hi,
                        const char *err, bool &failed) {
        if (failed || !request->hasParam(name, true)) return;
        const String vs = request->getParam(name, true)->value();
        char *end = nullptr;
        const long v = strtol(vs.c_str(), &end, 10);
        if (vs.length() == 0 || !end || *end != '\0' || v < lo || v > hi) {
            sendErr(400, err);
            failed = true;
            return;
        }
        dst = (uint8_t)v;
    };
    bool failed = false;
    getOctet("ap_channel", next->ap_channel, 1, 13,
             "channel must be 1-13", failed);
    getOctet("ap_max_clients", next->ap_max_clients, 1, 4,
             "max_clients must be 1-4 (ESP8266 SoftAP limit)", failed);
    if (failed) return;

    // Dotted-IP parameter helper: accepts one of several alias names
    // (first present wins).
    auto parseIpParam = [&](const char *n1, const char *n2, const char *n3,
                            uint8_t dst[4], const char *err) -> bool {
        const char *name = nullptr;
        if (n1 && request->hasParam(n1, true)) name = n1;
        else if (n2 && request->hasParam(n2, true)) name = n2;
        else if (n3 && request->hasParam(n3, true)) name = n3;
        if (!name) return true;
        String v = request->getParam(name, true)->value();
        v.trim();
        if (!ip4FromString(v.c_str(), dst)) {
            sendErr(400, err);
            return false;
        }
        return true;
    };

    // Hotspot LAN IP / gateway / subnet. Legacy callers may still send only
    // "ap_ip_octet" (203.0.113.X).
    bool ap_ip_given = false;
    if (request->hasParam("ap_ip", true)) {
        if (!parseIpParam("ap_ip", nullptr, nullptr, next->ap_ip,
                          "invalid hotspot IP (use a.b.c.d)")) {
            return;
        }
        ap_ip_given = true;
    } else if (request->hasParam("ap_ip_octet", true)) {
        uint8_t oct = 0;
        bool oct_failed = false;
        getOctet("ap_ip_octet", oct, 1, 253,
                 "hotspot IP last octet must be 1-253 (203.0.113.X)",
                 oct_failed);
        if (oct_failed) return;
        next->ap_ip[0] = AP_IP_A;
        next->ap_ip[1] = AP_IP_B;
        next->ap_ip[2] = AP_IP_C;
        next->ap_ip[3] = oct;
        ap_ip_given = true;
    }
    const bool gw_given =
        request->hasParam("ap_gateway", true) ||
        request->hasParam("ap_gw", true);
    if (!parseIpParam("ap_gateway", "ap_gw", nullptr, next->ap_gw,
                      "invalid hotspot gateway (use a.b.c.d)")) {
        return;
    }
    if (ap_ip_given && !gw_given) {
        // NAT/ARP requires the advertised gateway to be the hotspot IP.
        memcpy(next->ap_gw, next->ap_ip, 4);
    }
    if (!parseIpParam("ap_subnet", "ap_mask", nullptr, next->ap_mask,
                      "invalid hotspot subnet mask (e.g. 255.255.255.0)")) {
        return;
    }

    // DHCP pool: full dotted IPs from the new UI, or legacy last-octet ints.
    auto parsePool = [&](const char *name, const char *alt, uint8_t dst[4],
                         const char *err) -> bool {
        const char *src = nullptr;
        if (request->hasParam(name, true)) src = name;
        else if (alt && request->hasParam(alt, true)) src = alt;
        if (!src) return true;
        String v = request->getParam(src, true)->value();
        v.trim();
        if (v.indexOf('.') >= 0) {
            if (!ip4FromString(v.c_str(), dst)) {
                sendErr(400, err);
                return false;
            }
            return true;
        }
        // Legacy last-octet form (2-254, 203.0.113.X).
        char *end = nullptr;
        const long n = strtol(v.c_str(), &end, 10);
        if (v.length() == 0 || !end || *end != '\0' || n < 2 || n > 254) {
            sendErr(400, err);
            return false;
        }
        dst[0] = AP_IP_A;
        dst[1] = AP_IP_B;
        dst[2] = AP_IP_C;
        dst[3] = (uint8_t)n;
        return true;
    };
    if (!parsePool("dhcp_start", "dhcp_start_ip", next->dhcp_start_ip,
                   "invalid DHCP pool start (use a.b.c.d inside the hotspot subnet)") ||
        !parsePool("dhcp_end", "dhcp_end_ip", next->dhcp_end_ip,
                   "invalid DHCP pool end (use a.b.c.d inside the hotspot subnet)")) {
        return;
    }

    // Optional upstream (STA) static-IP configuration.
    if (!parseIpParam("sta_ip", "sta_static_ip", nullptr, next->sta_ip,
                      "invalid upstream static IP (use a.b.c.d)") ||
        !parseIpParam("sta_gateway", "sta_static_gateway", "sta_gw", next->sta_gw,
                      "invalid upstream static gateway (use a.b.c.d)") ||
        !parseIpParam("sta_subnet", "sta_static_subnet", "sta_mask", next->sta_mask,
                      "invalid upstream static subnet mask (use a.b.c.d)") ||
        !parseIpParam("sta_dns", "sta_static_dns", nullptr, next->sta_dns,
                      "invalid upstream static DNS (use a.b.c.d; 0.0.0.0 = gateway)")) {
        return;
    }

    char verr[140];
    if (!networkSettingsValidate(*next, verr, sizeof(verr))) {
        sendErr(400, verr);
        return;
    }

    // Detect what needs a runtime apply.
    const bool ap_addr_changed =
        memcmp(prev->ap_ip, next->ap_ip, 4) != 0 ||
        memcmp(prev->ap_gw, next->ap_gw, 4) != 0 ||
        memcmp(prev->ap_mask, next->ap_mask, 4) != 0;
    const bool pool_changed =
        memcmp(prev->dhcp_start_ip, next->dhcp_start_ip, 4) != 0 ||
        memcmp(prev->dhcp_end_ip, next->dhcp_end_ip, 4) != 0;
    const bool hotspot_changed =
        (next->hotspot_enabled != prev->hotspot_enabled) ||
        (next->ap_channel != prev->ap_channel) ||
        (next->ap_max_clients != prev->ap_max_clients) ||
        ap_addr_changed || pool_changed;
    const bool sta_changed =
        (next->sta_static != prev->sta_static) ||
        memcmp(prev->sta_ip, next->sta_ip, 4) != 0 ||
        memcmp(prev->sta_gw, next->sta_gw, 4) != 0 ||
        memcmp(prev->sta_mask, next->sta_mask, 4) != 0 ||
        memcmp(prev->sta_dns, next->sta_dns, 4) != 0;

    Config &cfg = netCfg();
    cfg.settings = *next;
    if (!cfg.save()) {
        cfg.settings = *prev;
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"save failed\"}");
        return;
    }

    // Apply immediately-applicable policies.
    setAppLanguage(cfg.settings.language);
    VoucherEngine::setClockDeny(cfg.settings.clock_deny);
    NetworkManager &nm = NetworkManager::instance();
    nm.set_auto_connect(cfg.settings.auto_connect);
    nm.set_ap_options(cfg.settings.ap_channel, cfg.settings.ap_max_clients);
    nm.set_ap_network(cfg.settings.ap_ip, cfg.settings.ap_gw,
                      cfg.settings.ap_mask);
    nm.set_dhcp_pool(cfg.settings.dhcp_start_ip, cfg.settings.dhcp_end_ip);
    nm.set_sta_static(cfg.settings.sta_static, cfg.settings.sta_ip,
                      cfg.settings.sta_gw, cfg.settings.sta_mask,
                      cfg.settings.sta_dns);

    if (hotspot_changed) {
        // Deferred so this HTTP reply is flushed before the AP changes.
        m_ap_toggle_on = cfg.settings.hotspot_enabled;
        m_ap_toggle_at = millis() + 400UL;
        if (m_ap_toggle_at == 0) m_ap_toggle_at = 1;
    }
    const bool sta_apply_scheduled =
        sta_changed && strlen(cfg.settings.sta_ssid) > 0;
    if (sta_apply_scheduled) {
        m_sta_apply_at = millis() + 900UL;
        if (m_sta_apply_at == 0) m_sta_apply_at = 1;
    }

    char ip_ap[16], ip_gw[16], ip_mask[16], ip_ds[16], ip_de[16];
    char ip_sip[16], ip_sgw[16], ip_smask[16], ip_sdns[16];
    ip4ToString(cfg.settings.ap_ip, ip_ap);
    ip4ToString(cfg.settings.ap_gw, ip_gw);
    ip4ToString(cfg.settings.ap_mask, ip_mask);
    ip4ToString(cfg.settings.dhcp_start_ip, ip_ds);
    ip4ToString(cfg.settings.dhcp_end_ip, ip_de);
    ip4ToString(cfg.settings.sta_ip, ip_sip);
    ip4ToString(cfg.settings.sta_gw, ip_sgw);
    ip4ToString(cfg.settings.sta_mask, ip_smask);
    ip4ToString(cfg.settings.sta_dns, ip_sdns);

    Serial.printf("[ADMIN] settings saved: hotspot=%d ch=%u max=%u "
                  "ap=%s mask=%s pool=%s-%s sta_static=%d lang=%s auto=%d "
                  "clock=%s\n",
                  cfg.settings.hotspot_enabled ? 1 : 0,
                  (unsigned)cfg.settings.ap_channel,
                  (unsigned)cfg.settings.ap_max_clients,
                  ip_ap, ip_mask, ip_ds, ip_de,
                  cfg.settings.sta_static ? 1 : 0,
                  cfg.settings.language,
                  cfg.settings.auto_connect ? 1 : 0,
                  cfg.settings.clock_deny ? "deny" : "allow");

    ChunkedJson j;
    j.appendfP(PSTR("{\"ok\":true,\"hotspot_enabled\":%s,\"auto_connect\":%s,"
              "\"clock_policy\":\"%s\",\"ap_channel\":%u,"
              "\"ap_max_clients\":%u,\"ap_ip\":\"%s\",\"ap_gateway\":\"%s\","
              "\"ap_subnet\":\"%s\",\"dhcp_start\":\"%s\",\"dhcp_end\":\"%s\","
              "\"ap_ip_octet\":%u,\"dhcp_start_octet\":%u,"
              "\"dhcp_end_octet\":%u,\"lan_public\":%s,"
              "\"sta_static\":%s,\"sta_static_ip\":\"%s\","
              "\"sta_static_gateway\":\"%s\",\"sta_static_subnet\":\"%s\","
              "\"sta_static_dns\":\"%s\",\"language\":\"%s\","
              "\"apply_scheduled\":%s,\"sta_apply_scheduled\":%s,"
              "\"reconnect_required\":%s,\"lockout_guard\":%s}\n"),
              cfg.settings.hotspot_enabled ? "true" : "false",
              cfg.settings.auto_connect ? "true" : "false",
              cfg.settings.clock_deny ? "deny" : "allow",
              (unsigned)cfg.settings.ap_channel,
              (unsigned)cfg.settings.ap_max_clients,
              ip_ap, ip_gw, ip_mask, ip_ds, ip_de,
              (unsigned)cfg.settings.ap_ip[3],
              (unsigned)cfg.settings.dhcp_start_ip[3],
              (unsigned)cfg.settings.dhcp_end_ip[3],
              ip4IsPublicRange(cfg.settings.ap_ip) ? "true" : "false",
              cfg.settings.sta_static ? "true" : "false",
              ip_sip, ip_sgw, ip_smask, ip_sdns,
              appLanguage(),
              hotspot_changed ? "true" : "false",
              sta_apply_scheduled ? "true" : "false",
              (hotspot_changed && ap_addr_changed) ? "true" : "false",
              (!cfg.settings.hotspot_enabled &&
               !nm.is_sta_connected()) ? "true" : "false");
    j.send(request);
}

// Known files shown on the Storage page.
struct StorageFileDef { const char *path; };
static const StorageFileDef kStorageFiles[] = {
    { "/index.html" },
    { "/admin.html" },
    { "/config/network.json" },
    { "/config/packages.json" },
    { "/config/vouchers.json" },
    { "/config/payments.json" },
    { "/config/portal.json" },
    { "/config/admin.json" },
    { "/config/sessions.json" },
    { "/config/clients.json" },
};

void AdminApi::handleStorage(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    FSInfo info;
    uint32_t total = 0, used = 0;
    if (LittleFS.info(info)) {
        total = (uint32_t)info.totalBytes;
        used = (uint32_t)info.usedBytes;
    }
    ChunkedJson j;
    j.appendf("{\"ok\":true,\"fs_total\":%u,\"fs_used\":%u,\"fs_free\":%u,"
              "\"files\":[",
              (unsigned)total, (unsigned)used,
              (unsigned)(total > used ? total - used : 0));
    bool first = true;
    for (size_t i = 0; i < sizeof(kStorageFiles) / sizeof(kStorageFiles[0]);
         ++i) {
        const char *path = kStorageFiles[i].path;
        if (!LittleFS.exists(path)) {
            continue;
        }
        File f = LittleFS.open(path, "r");
        if (!f) {
            continue;
        }
        const uint32_t sz = (uint32_t)f.size();
        f.close();
        char esc[48];
        json_escape(path, esc, sizeof(esc));
        j.appendf("%s{\"path\":\"%s\",\"size\":%u}",
                  first ? "" : ",", esc, (unsigned)sz);
        first = false;
    }
    j.appendf("]}\n");
    j.send(request);
}

void AdminApi::handleStorageAction(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    String action = "cleanup";
    if (request->hasParam("action", true)) {
        action = request->getParam("action", true)->value();
        action.toLowerCase();
        action.trim();
    }
    if (action != "cleanup") {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"unknown storage action\"}");
        return;
    }
    // Remove stale atomic-write temp files left behind by interrupted saves.
    static const char *kTmpFiles[] = {
        "/config/network.json.tmp",
        "/config/packages.json.tmp",
        "/config/vouchers.json.tmp",
        "/config/payments.json.tmp",
        "/config/portal.json.tmp",
        "/config/admin.json.tmp",
        "/config/sessions.json.tmp",
        "/config/clients.json.tmp",
    };
    ChunkedJson j;
    j.appendf("{\"ok\":true,\"removed\":[");
    bool first = true;
    uint32_t removed = 0;
    for (size_t i = 0; i < sizeof(kTmpFiles) / sizeof(kTmpFiles[0]); ++i) {
        if (LittleFS.exists(kTmpFiles[i]) && LittleFS.remove(kTmpFiles[i])) {
            j.appendf("%s\"%s\"", first ? "" : ",", kTmpFiles[i]);
            first = false;
            ++removed;
        }
    }
    j.appendf("],\"removed_count\":%lu}\n", (unsigned long)removed);
    j.send(request);
}

// ---------------------------------------------------------------------------
// System reboot / factory reset (Admin -> Settings)
// ---------------------------------------------------------------------------

// POST /admin/api/system/reboot — reply first, then restart after a short
// delay so the JSON response is flushed (poll() in loop() calls ESP.restart()).
void AdminApi::handleSystemReboot(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    if (m_reset_at != 0) {
        // A factory reset is already queued; do not let a plain reboot jump
        // ahead of the config wipe.
        request->send(409, "application/json",
                      "{\"ok\":false,\"error\":\"factory reset pending\"}");
        return;
    }
    Logger::instance().log("[ADMIN] reboot requested from admin UI");
    request->send(200, "application/json",
                  "{\"ok\":true,\"message\":\"rebooting\"}");
    m_reboot_at = millis() + 1200;
    if (m_reboot_at == 0) m_reboot_at = 1;
}

// POST /admin/api/system/reset — factory reset. Deletes every /config file
// (network, packages, vouchers, payments, portal texts, admin credentials,
// sessions, client history, backups and temp files) and reboots. On the next
// boot every module falls back to its defaults: AP 192.168.4.1/24, DHCP pool
// 192.168.4.100-.200, default packages + starter vouchers, admin password
// "admin", language en, no upstream STA credentials, AP-only (no NAT uplink).
// Two-step guard: the request must carry confirm=1.
void AdminApi::handleSystemReset(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }
    bool confirmed = false;
    if (request->hasParam("confirm", true)) {
        const String v = request->getParam("confirm", true)->value();
        confirmed = (v == "1" || v == "true" || v == "yes");
    } else if (request->hasParam("confirm")) {
        const String v = request->getParam("confirm")->value();
        confirmed = (v == "1" || v == "true" || v == "yes");
    }
    if (!confirmed) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"confirm=1 required\"}");
        return;
    }

    // The wipe happens in poll() right before ESP.restart(): the HTTP response
    // is flushed first and no request handler runs in between, so no module
    // can persist a fresh config snapshot after the wipe.
    Logger::instance().log("[ADMIN] factory reset requested from admin UI");

    request->send(200, "application/json",
                  "{\"ok\":true,\"message\":\"factory reset — rebooting\","
                  "\"ap_ip\":\"192.168.4.1\",\"reboot_in_ms\":2000}");
    m_reset_at = millis() + 2000;
    if (m_reset_at == 0) m_reset_at = 1;
    // Cancel any pending plain reboot so it cannot fire before the wipe.
    m_reboot_at = 0;
}

// ---------------------------------------------------------------------------
// Client history (architecture.md §4 — bounded recent-clients list)
// ---------------------------------------------------------------------------

void AdminApi::handleClientHistory(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }

    ClientTracker &ct = ClientTracker::instance();
    const uint32_t n = ct.historyCount();

    // Growable heap buffer (freed with the response): one 1.7 KB buffer
    // previously lived in permanent BSS; now it only exists while needed.
    ChunkedJson j;
    j.appendf("{\"ok\":true,\"count\":%u,\"clients\":[", (unsigned)n);
    bool first = true;
    for (uint32_t i = 0; i < n; ++i) {
        const ClientHistoryEntry *e = ct.historyAt(i);
        if (!e) {
            continue;
        }
        j.appendf("%s{\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\","
                  "\"first_seen\":%lu,\"last_seen\":%lu,"
                  "\"connect_count\":%u}",
                  first ? "" : ",",
                  e->mac[0], e->mac[1], e->mac[2],
                  e->mac[3], e->mac[4], e->mac[5],
                  (unsigned long)e->first_seen_epoch,
                  (unsigned long)e->last_seen_epoch,
                  (unsigned)e->connect_count);
        first = false;
    }
    j.appendf("]}\n");
    j.send(request);
}

// ---------------------------------------------------------------------------
// Ring log (architecture.md §3 — Logger)
// ---------------------------------------------------------------------------

void AdminApi::handleLog(AsyncWebServerRequest *request)
{
    if (!requireAuth(request)) {
        return;
    }

    Logger &lg = Logger::instance();
    const uint32_t n = lg.count();

    // Growable heap buffer (freed when the response completes). Lines are
    // truncated to 79 chars by lineAt() so each append is small.
    ChunkedJson j;
    j.appendf("{\"ok\":true,\"total\":%lu,\"lines\":[",
              (unsigned long)lg.totalWritten());
    bool first = true;
    for (uint32_t i = 0; i < n; ++i) {
        char line[80];
        if (!lg.lineAt(i, line, sizeof(line))) {
            continue;
        }
        char esc[100];
        json_escape(line, esc, sizeof(esc));
        j.appendf("%s\"%s\"", first ? "" : ",", esc);
        first = false;
    }
    j.appendf("]}\n");
    j.send(request);
}