/*
 * ============================================================================
 * FAMHOTSPOT — WebPortal.cpp  (Phase 3+4: captive portal + voucher API)
 * ----------------------------------------------------------------------------
 * See WebPortal.h. Routes:
 *   GET    /                  portal page (LittleFS /index.html, FS fallback)
 *   POST   /auth              real voucher validation (VoucherEngine)
 *   GET    /status            JSON session state for the polling JS
 *   POST   /logout            customer disconnect (Phase 6)
 *   GET    /api/packages      package list JSON (dynamic portal cards)
 *   GET    /api/payment       bKash/Nagad/WhatsApp info (Phase 8)
 *   GET    /generate_204,
 *          /hotspot-detect.html,
 *          /ncsi.txt, ...     OS-specific captive-portal probe answers
 *
 * NOTE: the voucher/package admin endpoints moved to the authenticated
 * AdminApi (under /admin/api/, Phases 10+11) — the old unauthenticated
 * /admin/vouchers + /admin/report routes were removed (security hardening).
 *
 * Memory notes:
 *   • All JSON is built manually (snprintf) — no ArduinoJson anywhere.
 *   • Large list responses (voucher list, report) are STREAMED through
 *     AsyncResponseStream (1,460 B ring buffer) instead of multi-KB static
 *     buffers, keeping the static RAM footprint minimal.
 * ============================================================================
 */

#include "pch.h"
#include <LittleFS.h>
#include <ESP8266WiFi.h>
#include <ESPAsyncWebServer.h>

#include "web/WebPortal.h"
#include "web/AdminApi.h"
#include "auth/AuthState.h"
#include "business/PackageManager.h"
#include "business/VoucherEngine.h"
#include "business/PaymentManager.h"
#include "business/PortalManager.h"
#include "net/ClientTracker.h"
#include "sys/SessionManager.h"
#include "sys/Logger.h"
#include "core/Config.h"
#include "core/MacUtil.h"
#include "web/WebUtil.h"
#include <memory>

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// Escape a NUL-terminated string into `dst` (JSON string body, no quotes).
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

// Send a JSON body stored in flash (PROGMEM/PSTR) without ever passing the
// flash pointer to request->send(): copy it into a small stack scratch first
// (send() copies the bytes into its response object before returning).
static void sendFlashJson(AsyncWebServerRequest *request, int code,
                          const char *pgm)
{
    char buf[160];
    size_t n = strlen_P(pgm);
    if (n >= sizeof(buf)) n = sizeof(buf) - 1;
    memcpy_P(buf, pgm, n);
    buf[n] = '\0';
    request->send(code, "application/json", buf);
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

WebPortal::WebPortal() : m_server(80)
{
}

WebPortal::~WebPortal()
{
    if (m_started) {
        m_server.end();
        m_started = false;
    }
}

WebPortal& WebPortal::instance()
{
    static WebPortal s_instance;
    return s_instance;
}

bool WebPortal::begin()
{
    // 1) Mount LittleFS (idempotent — Config::load() may already have mounted
    //    it; LittleFS.begin() returns true when already mounted).
    m_fs_ok = LittleFS.begin();
    if (!m_fs_ok) {
        Serial.println(F("[WEB] LittleFS mount FAILED — serving fallback page"));
    } else if (!LittleFS.exists("/index.html")) {
        Serial.println(F("[WEB] /index.html missing on LittleFS — run 'pio run -t uploadfs' (serving fallback page)"));
    }

    // 2) Register the single catch-all handler. Every request (portal + admin)
    // is dispatched by WebPortal::dispatch() — no per-route handler objects
    // are allocated on the heap (that used to cost several KB at boot).
    // NOTE: the listening socket is NOT opened here; main.cpp calls
    // startServer() at the end of setup() once all subsystems are ready.
    m_server.onNotFound([this](AsyncWebServerRequest *request) {
        dispatch(request);
    });

    // JSON bodies for the admin packages/restore endpoints. The catch-all's
    // onBody hook receives them before the request handler runs.
    m_server.onRequestBody([](AsyncWebServerRequest *request, uint8_t *data,
                              size_t len, size_t index, size_t total) {
        AdminApi::instance().collectBody(request, data, len, index, total);
    });

    // Admin API "registration" is a no-op now (AdminApi::dispatch is called
    // from dispatch()); kept so the boot log/ordering stays unchanged.
    AdminApi::instance().begin(m_server);

    Serial.println(F("[WEB] routes registered (listener starts after init)"));
    return true;
}

// Open the HTTP listener (port 80). Called from main.cpp at the END of
// setup(), after packages, vouchers, admin auth, sessions and history have
// loaded, so incoming requests never compete with boot-time allocations.
bool WebPortal::startServer()
{
    if (m_started) {
        return true;
    }
    m_server.begin();
    m_started = true;

    Serial.printf("[WEB] Captive portal listening on http://%s (fs=%s)\n",
                   WiFi.softAPIP().toString().c_str(),
                   m_fs_ok ? "LittleFS" : "fallback");
    return true;
}

// ---------------------------------------------------------------------------
// Request dispatcher (single catch-all handler — see WebPortal::begin)
// ---------------------------------------------------------------------------

static bool portalProbePath(const String &u)
{
    return u == "/generate_204" ||
           u == "/gen_204" ||
           u == "/hotspot-detect.html" ||
           u == "/library/test/success.html" ||
           u == "/success.txt" ||
           u == "/success.html" ||
           u == "/ncsi.txt" ||
           u == "/connecttest.txt" ||
           u == "/redirect" ||
           u == "/canonical.html" ||
           u == "/connectivity-check.html";
}

// Diagnostic serial trace for captive-portal probes / page loads. Keeps the
// Host + User-Agent visible in the serial log so real Windows/Android probe
// behaviour can be confirmed (which URLs each OS asks for and what it gets).
// Only the probe paths and "/" are logged every time; other GETs are
// rate-limited to one line per 500 ms so app noise cannot flood UART TX.
static void logPortalHttp(const char *tag, AsyncWebServerRequest *request)
{
    // Host is already available via request->host(); keep returning it in the
    // same diagnostic format without retaining the raw Host header list node.
    const String &hosts_ref = request->host();
    const char *hosts = hosts_ref.c_str();
    const AsyncWebHeader *ua = request->getHeader("User-Agent");
    const char *uas = ua ? ua->value().c_str() : "";
    const IPAddress rip = request->client()->remoteIP();
    const uint8_t authed =
        AuthState::instance().is_authenticated((uint32_t)rip) ? 1 : 0;
    Serial.printf("[HTTP] %-5s %.44s host=%.44s ua=%.40s from "
                  "%u.%u.%u.%u auth=%u heap=%u\n",
                  tag, request->url().c_str(), hosts, uas,
                  rip[0], rip[1], rip[2], rip[3], (unsigned)authed,
                  (unsigned)ESP.getFreeHeap());
}

// Minimal heap-lean 302 for captive-portal probes. The stock
// request->redirect() builds an AsyncBasicResponse with its own header list;
// probes can arrive while a phone/PC is re-probing and the heap is tight, so
// this uses only the lean response object (works down to ~900 B free heap).
// Every probe gets an explicit Location + Content-Length: 0.
class LeanRedirectResponse : public LeanResponse {
public:
    LeanRedirectResponse(int code, const char *location) : LeanResponse()
    {
        initResponse(code, "");
        addHeader("Location", location, false);
        addHeader("Cache-Control", "no-store", false);
        _contentLength = 0;
        _sendContentLength = true;
        _valid = true;
    }

protected:
    size_t queueBody(AsyncClient *, bool &done, bool &ok, size_t) final
    {
        ok = true;
        done = true;
        return 0;   // no body
    }
};

static bool sendLeanRedirect(AsyncWebServerRequest *request, int code,
                             const char *location)
{
    SystemMonitor::instance().sampleHeap();
    if (ESP.getFreeHeap() < 900) {
        request->abort();
        return false;
    }
    LeanRedirectResponse *resp =
        new (std::nothrow) LeanRedirectResponse(code, location);
    if (!resp) {
        request->abort();
        return false;
    }
    request->send(resp);
    return true;
}

// Flash-string helpers for deviceNameFromUa() below. On ESP8266 the standard
// strstr()/strlen()/memcpy() are allowed to use 32-bit loads, which fault with
// LoadStoreError (Exception 3) when handed a PROGMEM/PSTR pointer. Read every
// flash byte explicitly with pgm_read_byte() instead.
static const char *findP(const char *hay, PGM_P needle)
{
    if (!hay || !needle) {
        return nullptr;
    }
    const char n0 = (char)pgm_read_byte(needle);
    if (n0 == '\0') {
        return hay;
    }
    for (; *hay; ++hay) {
        if (*hay != n0) {
            continue;
        }
        const char *h = hay;
        PGM_P n = needle;
        while (*h && (char)pgm_read_byte(n) &&
               *h == (char)pgm_read_byte(n)) {
            ++h;
            ++n;
        }
        if ((char)pgm_read_byte(n) == '\0') {
            return hay;
        }
    }
    return nullptr;
}

static bool containsP(const char *hay, PGM_P needle)
{
    return findP(hay, needle) != nullptr;
}

static bool endsWithP(const char *s, size_t len, PGM_P suffix)
{
    size_t slen = 0;
    while ((char)pgm_read_byte(suffix + slen)) {
        ++slen;
    }
    if (slen > len) {
        return false;
    }
    const char *p = s + (len - slen);
    for (size_t i = 0; i < slen; ++i) {
        if (p[i] != (char)pgm_read_byte(suffix + i)) {
            return false;
        }
    }
    return true;
}

static bool ciEqP(const char *s, size_t len, PGM_P p)
{
    for (size_t i = 0; i < len; ++i) {
        char a = s[i];
        char b = (char)pgm_read_byte(p + i);
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) {
            return false;
        }
    }
    return (char)pgm_read_byte(p + len) == '\0';
}

static void copyFlashStr(char *out, size_t out_sz, PGM_P s)
{
    if (!out || out_sz < 1) {
        return;
    }
    size_t i = 0;
    while (i + 1 < out_sz) {
        char c = (char)pgm_read_byte(s + i);
        if (c == '\0') {
            break;
        }
        out[i++] = c;
    }
    out[i] = '\0';
}

// Locale tokens such as "en-us" / "en" appear between "Android X;" and the
// model on some older UAs: "(Linux; U; Android 4.0.3; en-us; HTC Sensation
// Build/IML74K)". Treat them as "no model here" and skip to the next token.
static bool isLocaleToken(const char *s, size_t len)
{
    if (len == 2) {
        return ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) &&
               ((s[1] >= 'a' && s[1] <= 'z') || (s[1] >= 'A' && s[1] <= 'Z'));
    }
    if (len == 5 && (s[2] == '-' || s[2] == '_')) {
        return ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) &&
               ((s[1] >= 'a' && s[1] <= 'z') || (s[1] >= 'A' && s[1] <= 'Z')) &&
               ((s[3] >= 'a' && s[3] <= 'z') || (s[3] >= 'A' && s[3] <= 'Z')) &&
               ((s[4] >= 'a' && s[4] <= 'z') || (s[4] >= 'A' && s[4] <= 'Z'));
    }
    return false;
}

// Derive a friendly, short device name from an HTTP User-Agent header.
// Mirrors detectDeviceName() in index.html, so clients are still named when an
// already-open portal page (cached before an OTA/FS update) or an OS captive-
// portal probe hits the device without the ?dn= hint. Output is plain ASCII;
// ClientTracker::setNameForIp() sanitizes it again before storing.
static void deviceNameFromUa(const char *ua, char *out, size_t out_sz)
{
    if (!out || out_sz < 2) {
        return;
    }
    out[0] = '\0';
    if (!ua || !*ua) {
        return;
    }
    auto put = [out, out_sz](PGM_P s) {
        copyFlashStr(out, out_sz, s);
    };
    // PSTR keeps every literal in flash (.rodata otherwise consumes DRAM on
    // ESP8266); only the pgm_read_byte() helpers above touch those pointers.
    if (containsP(ua, PSTR("iPhone")))      { put(PSTR("iPhone")); return; }
    if (containsP(ua, PSTR("iPad")))        { put(PSTR("iPad")); return; }
    if (containsP(ua, PSTR("iPod")))        { put(PSTR("iPod")); return; }
    if (containsP(ua, PSTR("PlayStation"))) { put(PSTR("PlayStation")); return; }
    if (containsP(ua, PSTR("Xbox")))        { put(PSTR("Xbox")); return; }
    if (containsP(ua, PSTR("SmartTV")) || containsP(ua, PSTR("SMART-TV")) ||
        containsP(ua, PSTR("Tizen")) || containsP(ua, PSTR("Web0S")) ||
        containsP(ua, PSTR("BRAVIA")) || containsP(ua, PSTR("HbbTV")) ||
        containsP(ua, PSTR("Android TV")) || containsP(ua, PSTR("AFT"))) {
        put(PSTR("Smart TV"));
        return;
    }
    const char *a = findP(ua, PSTR("Android"));
    if (a) {
        // Model sits after the first ';' following "Android X":
        //   "(Linux; Android 13; SM-S911B Build/...)" -> "SM-S911B"
        //   "(Linux; U; Android 13; SM-A536E Build/...; wv)" -> "SM-A536E"
        const char *semi = strchr(a, ';');
        if (semi) {
            const char *s = semi + 1;
            for (int attempt = 0; attempt < 2; ++attempt) {
                while (*s == ' ' || *s == '\t') {
                    ++s;
                }
                const char *e = s + strlen(s);
                const char *p = strchr(s, ';');
                if (p && p < e) e = p;
                p = strchr(s, ')');
                if (p && p < e) e = p;
                p = findP(s, PSTR(" Build/"));
                if (p && p < e) e = p;
                while (e > s && (e[-1] == ' ' || e[-1] == '\t')) {
                    --e;
                }
                const size_t tlen = (size_t)(e - s);
                if (attempt == 0 && isLocaleToken(s, tlen)) {
                    // Skip "en-us" / "en" style locale token and retry on the
                    // next ';' separated field.
                    const char *next = strchr(s, ';');
                    if (!next || next >= s + strlen(s)) {
                        break;
                    }
                    s = next + 1;
                    continue;
                }
                if (endsWithP(s, tlen, PSTR(" wv"))) {
                    e -= 3;
                    while (e > s && (e[-1] == ' ' || e[-1] == '\t')) {
                        --e;
                    }
                }
                size_t len = (size_t)(e - s);
                if (len > CLIENT_NAME_MAX) {
                    len = CLIENT_NAME_MAX;
                }
                const bool generic = (len < 2) ||
                    (len == 6 && ciEqP(s, 6, PSTR("Mobile"))) ||
                    (len == 6 && ciEqP(s, 6, PSTR("Tablet"))) ||
                    (len == 5 && ciEqP(s, 5, PSTR("Linux"))) ||
                    (len == 1 && (s[0] == 'K' || s[0] == 'U'));
                if (!generic) {
                    memcpy(out, s, len);
                    out[len] = '\0';
                    return;
                }
                break;
            }
        }
        put(containsP(ua, PSTR("Mobile")) ? PSTR("Android Phone")
                                          : PSTR("Android Tablet"));
        return;
    }
    if (containsP(ua, PSTR("Windows")) || containsP(ua, PSTR("NCSI"))) {
        put(PSTR("Windows PC"));
        return;
    }
    if (containsP(ua, PSTR("Macintosh")) || containsP(ua, PSTR("Mac OS X"))) {
        put(PSTR("Mac"));
        return;
    }
    if (containsP(ua, PSTR("CrOS"))) {
        put(PSTR("Chromebook"));
        return;
    }
    if (containsP(ua, PSTR("Dalvik"))) {
        put(PSTR("Android Phone"));
        return;
    }
    if (containsP(ua, PSTR("CaptiveNetworkSupport"))) {
        put(PSTR("Apple Device"));
        return;
    }
    if (containsP(ua, PSTR("Linux"))) {
        put(PSTR("Linux PC"));
        return;
    }
}

// True when the HTTP connection arrived on the ESP's station interface
// (i.e. a device on the main router reached the DHCP address the router gave
// the ESP, e.g. http://192.168.110.29/). SoftAP/captive-portal clients arrive
// on 192.168.4.1 instead. Used to send LAN-side visitors to the admin panel
// while keeping the customer portal on the gateway address and at /portal.
static bool isStationSideRequest(AsyncWebServerRequest *request)
{
    const IPAddress local = request->client()->localIP();
    const IPAddress sta = WiFi.localIP();
    return (uint32_t)sta != 0 && local == sta;
}

void WebPortal::dispatch(AsyncWebServerRequest *request)
{
    // Best-effort device naming for SoftAP clients: any HTTP request (portal
    // poll, cached page, OS probe, admin page opened over the AP IP) carries
    // the browser/OS User-Agent. Cheap table lookup; LAN-side admin requests
    // simply find no matching station and are ignored.
    if (!request->hasParam("dn")) {
        const AsyncWebHeader *ua = request->getHeader("User-Agent");
        if (ua) {
            char dn[CLIENT_NAME_MAX + 1];
            deviceNameFromUa(ua->value().c_str(), dn, sizeof(dn));
            if (dn[0]) {
                ClientTracker::instance().setNameForIp(
                    (uint32_t)request->client()->remoteIP(), dn);
            }
        }
    }

    // Admin page + /admin/api/* first (exact path+method match).
    if (AdminApi::instance().dispatch(request)) {
        return;
    }

    const String &url = request->url();
    const WebRequestMethod method = request->method();

    // Serial trace of captive-portal probes and page loads (diagnostics +
    // field support). Admin routes and /status polls are never logged.
    if (method == HTTP_GET) {
        if (portalProbePath(url)) {
            logPortalHttp("probe", request);
        } else if (url == "/" || url.length() == 0) {
            logPortalHttp("root", request);
        } else if (url != "/status") {
            static uint32_t s_last_other = 0;
            const uint32_t now_ms = millis();
            if ((uint32_t)(now_ms - s_last_other) >= 500UL) {
                s_last_other = now_ms;
                logPortalHttp("get", request);
            }
        }
    }

    // WPA2 password mode (voucher system off): every gateway / captive-probe /
    // unknown-path hit goes straight to the admin panel so the operator can
    // log in and Authorize or Disconnect clients. Handled before the portal
    // heap guard: a redirect response needs only ~500 B, and a WPA2 SoftAP
    // leaves just ~3 KB heap. Voucher redemption / portal logout are refused.
    // GET /api/portal stays reachable: the admin login page fetches it for
    // the saved language and operating mode (no customer data is exposed).
    if (!runtimeOpenAp() && !(method == HTTP_GET && url == "/api/portal")) {
        if (method == HTTP_POST) {
            // 409 response needs the library send() path — keep the guard.
            if (ESP.getFreeHeap() < 1600) {
                request->abort();
                return;
            }
            if (url == "/auth" || url == "/logout" ||
                url == "/api/free-trial") {
                request->send(409, "application/json",
                              "{\"ok\":false,\"error\":\"voucher system is off "
                              "(WPA2 password mode)\"}");
                return;
            }
        }
        if (method == HTTP_GET && url == "/favicon.ico") {
            if (ESP.getFreeHeap() < 1600) {
                request->abort();
                return;
            }
            request->send(204, "image/x-icon");
            return;
        }
        // Lean redirect: a probe/unknown-path redirect needs only ~500 B, so
        // it still works when the WPA2 SoftAP leaves a very small heap.
        // Relative Location works on both the SoftAP IP and the STA IP.
        sendLeanRedirect(request, 302, "/admin");
        return;
    }

    // Captive-portal probes are served BEFORE the portal heap guard: they
    // need only a tiny lean 302 / tiny body, and aborting a probe whenever
    // the heap dips makes Android/Windows conclude "no internet" instead of
    // raising the "Sign in to network" prompt / portal window.
    if (method == HTTP_GET && portalProbePath(url)) {
        handleProbe(request);
        return;
    }

    // Operator access through the main router (STA address, e.g.
    // http://192.168.110.29/) goes to the admin panel instead of showing the
    // customer portal, where redemption cannot activate a LAN device. The
    // customer portal stays on the SoftAP gateway (192.168.4.1) and on the
    // explicit /portal route used by the admin's Portal / Preview buttons.
    // API endpoints stay reachable so an open /portal preview can poll.
    if (method == HTTP_GET && isStationSideRequest(request) &&
        url != "/portal" && url != "/favicon.ico" &&
        url != "/status" && url != "/api/packages" &&
        url != "/api/payment" && url != "/api/portal" &&
        url != "/api/free-trial") {
        sendLeanRedirect(request, 302, "/admin");
        return;
    }

    // Heap safety valve for every other non-admin portal request (portal
    // JSON, portal HTML, /auth, /logout, /favicon.ico). Below a safe margin
    // we abort the connection without allocating anything: even a tiny
    // response needs library allocations and at that heap level could throw
    // OOM and abort the chip. The portal polls/retries on its next refresh.
    //
    // With the 64-entry NAPT table (~1.6 KB) and two associated clients
    // (a PC plus an Android phone whose Chrome/apps hold several TCP
    // connections) normal free heap is ~2.9-3.0 KB. The old 3.2 KB valve
    // therefore aborted every Android portal request ("site can't be
    // reached"), while the PC alone stayed just above it. The responders
    // keep their own margins (sendHtmlFile >= 2.1 KB, sendOwnedJson >= 1 KB,
    // redirects >= 0.9 KB), so 2.4 KB is a safe gate here.
    if (ESP.getFreeHeap() < 2400) {
        request->abort();
        return;
    }

    if (method == HTTP_GET) {
        // Explicit portal route for the admin's Portal / Preview Portal links
        // (the bare "/" on the STA address redirects to /admin above).
        if (url == "/portal")       { handleRoot(request); return; }
        if (url == "/" || url.length() == 0) { handleRoot(request); return; }
        // Browsers ask for /favicon.ico on every page load. Answer with an
        // empty 204 instead of streaming the 42 KB portal page again — it
        // keeps the ~5-PCB / ~8 KB heap budget free for the real fetches.
        if (url == "/favicon.ico")  {
            request->send(204, "image/x-icon");
            return;
        }
        if (url == "/status")       { handleStatus(request); return; }
        if (url == "/api/packages") { handlePackages(request); return; }
        if (url == "/api/payment")  { handlePaymentInfo(request); return; }
        if (url == "/api/portal")   { handlePortalInfo(request); return; }
        if (url == "/api/free-trial") { handleFreeTrialStatus(request); return; }
    } else if (method == HTTP_POST) {
        if (url == "/auth")           { handleAuth(request); return; }
        if (url == "/logout")         { handleLogout(request); return; }
        if (url == "/api/free-trial") { handleFreeTrial(request); return; }
    }

    // Unknown paths: serve the portal page (captive-portal behaviour — every
    // DNS name resolves to us, so any path should land on the portal).
    handleRoot(request);
}

// Payment info for the portal's "How to Pay" section (Phase 8).
void WebPortal::handlePaymentInfo(AsyncWebServerRequest *request)
{
    const PaymentSettings &s = PaymentManager::instance().settings();
    String body;
    body.reserve(560);   // default response ~434 B; grows if texts are longer
    body += "{\"ok\":true";
    // Heap scratch: escaped instructions can reach ~384 bytes; keep it off
    // the 4 KB cont stack.
    char *esc = (char *)malloc(400);
    if (!esc) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"low memory\"}");
        return;
    }
    body += ",\"bkash_number\":\"";
    json_escape(s.bkash_number, esc, 400);
    body += esc;
    body += "\",\"bkash_instructions\":\"";
    json_escape(s.bkash_instructions, esc, 400);
    body += esc;
    body += "\",\"nagad_number\":\"";
    json_escape(s.nagad_number, esc, 400);
    body += esc;
    body += "\",\"nagad_instructions\":\"";
    json_escape(s.nagad_instructions, esc, 400);
    body += esc;
    body += "\",\"whatsapp\":\"";
    json_escape(s.whatsapp, esc, 400);
    body += esc;
    body += "\",\"reference\":\"";
    json_escape(s.reference, esc, 400);
    body += esc;
    body += "\"}\n";
    free(esc);
    sendOwnedJson(request, 200, "application/json", std::move(body));
}

// Captive portal branding / texts (Prompt.md §5).
// Shared availability test for the free payment trial (portal JSON + the
// lightweight status poll). Only SoftAP clients with a known MAC qualify:
// they must not already have a live session/package (an active package blocks
// the daily reset until it ends) and must not have claimed today's
// (Asia/Dhaka calendar day) trial yet.
static bool freeTrialAvailableFor(AsyncWebServerRequest *request,
                                  uint16_t *out_minutes)
{
    const PortalSettings &s = PortalManager::instance().settings();
    if (out_minutes) {
        *out_minutes = s.free_trial_min;
    }
    if (!runtimeOpenAp() || s.free_trial_min == 0) {
        return false;
    }
    const uint32_t ip = (uint32_t)request->client()->remoteIP();
    uint8_t mac[6] = {0};
    bool have = ClientTracker::instance().macForIp(ip, mac);
    if (!have) {
        ClientTracker::instance().refresh(true);
        have = ClientTracker::instance().macForIp(ip, mac);
    }
    if (!have || macIsZero(mac)) {
        return false;
    }
    if (AuthState::instance().is_authenticated(ip)) {
        return false;   // active package/session — no reset while it runs
    }
    if (SessionManager::instance().isMacLive(mac)) {
        return false;   // MAC-bound session still live (offline / reconnecting)
    }
    if (VoucherEngine::instance().hasUsedFreeTrial(mac)) {
        return false;   // already claimed today's trial
    }
    return true;
}

void WebPortal::handlePortalInfo(AsyncWebServerRequest *request)
{
    // Lightweight handshake used by the admin page at boot and after login:
    // only the saved language + operating mode (no branding/customer data).
    // Keeps the response tiny so it fits the tight WPA2-mode heap.
    if (request->hasParam("boot")) {
        String boot;
        boot.reserve(96);
        boot += F("{\"ok\":true,\"language\":\"");
        boot += appLanguage();
        boot += F("\",\"open_ap\":");
        boot += runtimeOpenAp() ? "true" : "false";
        boot += F(",\"password_mode\":");
        boot += runtimeOpenAp() ? "false" : "true";
        boot += F("}\n");
        sendOwnedJson(request, 200, "application/json", std::move(boot));
        return;
    }

    const PortalSettings &s = PortalManager::instance().settings();
    // Reserve close to the actual response size (default portal JSON ~505 B)
    // instead of 1 KB: with two associated clients free heap can sit around
    // 2.9 KB, and String growth is automatic when custom texts are longer.
    String body;
    body.reserve(640);
    body += F("{\"ok\":true");
    char *esc = (char *)malloc(360);
    if (!esc) {
        request->send(500, "application/json",
                      "{\"ok\":false,\"error\":\"low memory\"}");
        return;
    }
    body += F(",\"title\":\"");
    json_escape(s.title, esc, 360);
    body += esc;
    body += F("\",\"subtitle\":\"");
    json_escape(s.subtitle, esc, 360);
    body += esc;
    body += F("\",\"welcome\":\"");
    json_escape(s.welcome, esc, 360);
    body += esc;
    body += F("\",\"support\":\"");
    json_escape(s.support, esc, 360);
    body += esc;
    body += F("\",\"terms\":\"");
    json_escape(s.terms, esc, 360);
    body += esc;
    body += F("\",\"language\":\"");
    body += appLanguage();
    body += F("\",\"open_ap\":");
    body += runtimeOpenAp() ? "true" : "false";
    body += F(",\"password_mode\":");
    body += runtimeOpenAp() ? "false" : "true";
    body += F(",\"free_trial_min\":");
    body += String((unsigned)s.free_trial_min);
    body += F(",\"free_trial_available\":");
    // Per-device availability: the free payment trial button is shown only
    // when the caller is a SoftAP client with a known MAC, has no active
    // package/session, and has not claimed TODAY's trial (Dhaka calendar day;
    // resets at local midnight once any active package has ended).
    const bool ft_avail = freeTrialAvailableFor(request, nullptr);
    body += ft_avail ? "true" : "false";
    body += F(",\"custom_enabled\":");
    body += s.custom_enabled ? "true" : "false";
    body += F(",\"custom_label\":\"");
    json_escape(s.custom_label, esc, 360);
    body += esc;
    body += F("\",\"custom_url\":\"");
    json_escape(s.custom_url, esc, 360);
    body += esc;
    body += F("\",\"custom_desc\":\"");
    json_escape(s.custom_desc, esc, 360);
    body += esc;
    body += F("\"}\n");
    free(esc);
    sendOwnedJson(request, 200, "application/json", std::move(body));
}

// ---------------------------------------------------------------------------
// GET / — portal page from LittleFS, or fallback
// ---------------------------------------------------------------------------

void WebPortal::handleRoot(AsyncWebServerRequest *request)
{
    // Heap-safe chunked stream (see WebUtil.h) — the built-in file send
    // buffers the whole 17 KB page and stalls on a ~9 KB heap.
    if (m_fs_ok && LittleFS.exists("/index.html")) {
        sendHtmlFile(request, "/index.html");
    } else {
        sendFallbackPage(request);
    }
}

void WebPortal::sendFallbackPage(AsyncWebServerRequest *request)
{
    // Tiny page: only shown when LittleFS has no portal image. No packages,
    // no styling beyond the essentials — but the voucher form still works.
    static const char FALLBACK[] PROGMEM =
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>FAM HOTSPOT</title><style>"
        "body{background:#0F172A;color:#E2E8F0;font-family:system-ui,sans-serif;"
        "margin:0;padding:24px;text-align:center}"
        "h1{color:#06B6D4;font-size:22px;letter-spacing:2px}"
        "input{padding:10px;border-radius:8px;border:1px solid #06B6D4;"
        "background:#1E293B;color:#fff;font-size:16px;width:180px}"
        "button{padding:10px 18px;border-radius:8px;border:none;background:#06B6D4;"
        "color:#0F172A;font-weight:700;font-size:16px}"
        "</style></head><body>"
        "<h1>FAM HOTSPOT</h1><p>Internet Gateway</p>"
        "<p style='color:#94A3B8'>Portal assets missing &mdash; flash the "
        "filesystem image (pio run -t uploadfs).</p>"
        "<form method='POST' action='/auth'>"
        "<input name='voucher' placeholder='XXXX-XXXX' maxlength='9'>"
        "<button type='submit'>Connect</button></form>"
        "</body></html>";
    // NOTE: ESPAsyncWebServer's send() copies the pointer into a String with a
    // normal RAM read. On ESP8266 a PROGMEM/PSTR string lives in flash at an
    // arbitrary (often odd) address, and the String copy performs 32-bit loads
    // — LoadStoreError (Exception 3). Copy the flash string into RAM first.
    const size_t n = strlen_P(FALLBACK);
    char *page = (char *)malloc(n + 1);
    if (!page) {
        request->send(503, "text/html", "Portal assets missing");
        return;
    }
    strcpy_P(page, FALLBACK);
    request->send(200, "text/html", page);
    free(page);
}

// ---------------------------------------------------------------------------
// POST /auth — real voucher validation (Phase 4)
// ---------------------------------------------------------------------------

// Per-IP voucher-guess limiter. Fixed 16-slot table keyed by client IP;
// 8 guesses per 60 s window. Returns true when allowed, false when the IP
// has exhausted its window (caller replies 429).
bool WebPortal::authRateLimit(uint32_t ip)
{
    const uint32_t now = millis();
    AuthAttempt *slot = nullptr;

    for (int i = 0; i < AUTH_RATE_MAX_IPS; ++i) {
        AuthAttempt &a = m_auth_attempts[i];
        // Expire stale windows.
        if (a.ip != 0 &&
            (uint32_t)(now - a.window_start_ms) > AUTH_RATE_WINDOW_MS) {
            memset(&a, 0, sizeof(a));
        }
        if (a.ip == ip) {
            slot = &a;
            break;
        }
        if (a.ip == 0 && !slot) {
            slot = &a;   // candidate free slot
        }
    }
    if (!slot) {
        return true;   // table full — fail open (rare; bounded by entropy)
    }

    if (slot->ip == 0) {
        slot->ip = ip;
        slot->window_start_ms = now;
        slot->count = 0;
    }
    if (slot->count >= AUTH_RATE_MAX) {
        return false;   // rate-limited
    }
    slot->count++;
    return true;
}

void WebPortal::handleAuth(AsyncWebServerRequest *request)
{
    if (!request->hasParam("voucher", true)) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"missing voucher\"}");
        return;
    }

    const uint32_t ip = (uint32_t)request->client()->remoteIP();

    // Brute-force guard: at most AUTH_RATE_MAX guesses per minute per IP.
    if (!authRateLimit(ip)) {
        Serial.printf("[VOUCHER] /auth rate-limited ip=%s\n",
                      request->client()->remoteIP().toString().c_str());
        request->send(429, "application/json",
                      "{\"ok\":false,\"error\":\"too many attempts — "
                      "try again in a minute\"}");
        return;
    }

    const AsyncWebParameter *pp = request->getParam("voucher", true);
    String voucher = pp->value();   // short-lived: freed when handler returns
    voucher.trim();
    voucher.toUpperCase();
    if (voucher.length() == 0 || voucher.length() > 24) {
        request->send(400, "application/json",
                      "{\"ok\":false,\"error\":\"voucher not found\"}");
        return;
    }

    // Resolve the caller's station MAC. Vouchers bind to the device MAC, not
    // the DHCP IP. A just-joined station may not have been polled yet (2 s
    // throttle) — force one poll so the redeem binds the real MAC. If it is
    // still unknown (e.g. admin/LAN-side request through the STA IP), keep
    // the legacy IP-only redeem path.
    uint8_t mac[6] = {0};
    bool have_mac = ClientTracker::instance().macForIp(ip, mac);
    if (!have_mac) {
        ClientTracker::instance().refresh(true);
        have_mac = ClientTracker::instance().macForIp(ip, mac);
    }

    // Parse the voucher parameter exactly as-is (format already enforced
    // client-side; the store lookup is the real gate).
    VoucherEngine &ve = VoucherEngine::instance();
    SessionManager &sm = SessionManager::instance();
    const VoucherEngine::RedeemResult result =
        ve.redeem(voucher.c_str(), ip, have_mac ? mac : nullptr);

    // Resolve the package name/TTL for the log + response (scan by code).
    // Per-voucher duration overrides (custom_ttl_min) and package TTL are
    // both handled by VoucherEngine::ttlSecondsFor().
    const VoucherEntry *entry = ve.findByCode(voucher.c_str());
    const char *pkg_name = "?";
    uint32_t ttl_s = AUTH_DEFAULT_TTL_S;
    uint16_t pkg_id = 0;
    if (entry) {
        pkg_id = entry->package_id;
        const PackageDef *pkg =
            PackageManager::instance().getById(entry->package_id);
        if (pkg) {
            pkg_name = pkg->name;
        }
        ttl_s = ve.ttlSecondsFor(*entry);
    }

    // Result lines use short literal labels only (no String copies of code /
    // IP / package in the low-heap request path; the tail of Serial.printf
    // keeps the original format for the startup log tooling).
    const char *rlabel = "other";
    switch (result) {
        case VoucherEngine::REDEEM_OK: rlabel = "connected"; break;
        case VoucherEngine::CODE_NOT_FOUND: rlabel = "not found"; break;
        case VoucherEngine::CODE_ALREADY_USED: rlabel = "already used"; break;
        case VoucherEngine::CODE_ALREADY_USED_SAME_MAC: rlabel = "already connected"; break;
        case VoucherEngine::CODE_REVOKED: rlabel = "revoked"; break;
        case VoucherEngine::CODE_EXPIRED: rlabel = "expired"; break;
        case VoucherEngine::CODE_CLOCK_INVALID: rlabel = "clock invalid"; break;
    }
    Serial.printf("[VOUCHER] /auth RESULT=%s\n", rlabel);
    Logger::instance().log("[VOUCHER] /auth %s", rlabel);

    // Send the 200 "connected" reply. `already` adds already_active:true (the
    // device re-entered a voucher whose live session was re-attached). Uses
    // direct send_P-literal + a tiny package scratch buffer (no String).
    auto send_auth_ok = [&](const char *resp_pkg, uint32_t ttl, bool already) {
        char json[224];
        char pkg_esc[48];
        json_escape(resp_pkg, pkg_esc, sizeof(pkg_esc));
        const bool unlim = (ttl == 0 || ttl == 0xFFFFFFFFu);
        const int n = snprintf_P(json, sizeof(json),
                 PSTR("{\"ok\":true,\"message\":\"%s\",\"package\":\"%s\","
                      "\"ttl\":%lu,\"unlimited\":%s%s}"),
                 already ? "already connected" : "connected", pkg_esc,
                 (unsigned long)(unlim ? 0 : ttl),
                 unlim ? "true" : "false",
                 already ? ",\"already_active\":true" : "");
        if (n > 0) {
            request->send(200, "application/json", json);
        }
    };

    switch (result) {
        case VoucherEngine::REDEEM_OK: {
            // Phase 5: register the session so SessionManager can enforce
            // expiry (30 s sweep) and survive reboots. The session follows
            // the station MAC, not the DHCP IP.
            sm.adopt(ip, have_mac ? mac : nullptr, pkg_id, ttl_s,
                     SessionManager::ttlIsPausable(ttl_s));
            send_auth_ok(pkg_name, ttl_s, false);
            break;
        }
        case VoucherEngine::CODE_ALREADY_USED_SAME_MAC: {
            // This device already redeemed this voucher. First look for a
            // still-live session bound to its MAC (re-attach it to the
            // current IP if DHCP changed it); if the local session record is
            // gone (logout, admin kick, reboot restore gap) but the voucher's
            // paid time has not run out, resume the remaining time without
            // charging again. Only when no time remains is this an error.
            const uint32_t live_rem =
                have_mac ? sm.reconnectMac(mac, ip) : 0;
            if (live_rem > 0) {
                const char *resp_pkg = pkg_name;
                const SessionEntry *s = have_mac ? sm.findByMac(mac)
                                                 : sm.findByIp(ip);
                if (s) {
                    const PackageDef *sp =
                        PackageManager::instance().getById(s->package_id);
                    if (sp) resp_pkg = sp->name;
                }
                send_auth_ok(resp_pkg, live_rem, true);
                break;
            }
            if (entry) {
                const uint32_t vrem = ve.remainingSecondsForVoucher(*entry);
                if (vrem > 0) {
                    // Resume the entitlement: keep the original start/expiry
                    // epochs so the portal shows the same session window.
                    const uint32_t started = entry->used_at;
                    const uint32_t expires =
                        (ttl_s == 0) ? 0u : (uint32_t)(started + ttl_s);
                    sm.resume(ip, have_mac ? mac : nullptr, entry->package_id,
                              vrem, started, expires,
                              SessionManager::ttlIsPausable(ttl_s));
                    const PackageDef *sp =
                        PackageManager::instance().getById(entry->package_id);
                    send_auth_ok(sp ? sp->name : pkg_name, vrem, false);
                    break;
                }
            }
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":"
                          "\"this voucher has already been used\"}");
            break;
        }
        case VoucherEngine::CODE_ALREADY_USED:
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":"
                          "\"this voucher has already been used\"}");
            break;
        case VoucherEngine::CODE_NOT_FOUND:
            request->send(404, "application/json",
                          "{\"ok\":false,\"error\":\"voucher not found\"}");
            break;
        case VoucherEngine::CODE_REVOKED:
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"voucher revoked\"}");
            break;
        case VoucherEngine::CODE_EXPIRED:
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"voucher expired\"}");
            break;
        case VoucherEngine::CODE_CLOCK_INVALID:
            request->send(400, "application/json",
                          "{\"ok\":false,\"error\":\"clock not synchronized "
                          "— voucher validity cannot be verified\"}");
            break;
    }
}

// ---------------------------------------------------------------------------
// POST /api/free-trial — one-time free internet for payment (PAYM-XXXX)
// Grants the caller's device `free_trial_min` minutes of internet so it can
// open bKash/Nagad before paying. Creates a used, MAC-bound PAYM-XXXX voucher
// with custom TTL = minutes, records the MAC + Dhaka calendar day in the
// persistent trial ledger (one trial per device PER DAY — resets at local
// midnight, never while a package/session is active because authenticated
// devices are refused here and hidden in the portal UI), starts a normal
// session, and returns JSON.
// ---------------------------------------------------------------------------
// Flash-resident JSON replies for POST /api/free-trial (keeps ~380 B of
// literals out of DRAM, which is tight on this build).
static const char FT_JSON_LOW_HEAP[] PROGMEM =
    "{\"ok\":false,\"used\":false,\"error\":\"low memory on device — please retry\"}";
static const char FT_JSON_NO_DEVICE[] PROGMEM =
    "{\"ok\":false,\"used\":false,\"error\":\"device not identified — reconnect to Wi-Fi and try again\"}";
static const char FT_JSON_ALREADY[] PROGMEM =
    "{\"ok\":false,\"used\":false,\"error\":\"already connected\"}";
static const char FT_JSON_USED[] PROGMEM =
    "{\"ok\":false,\"used\":true,\"error\":\"free trial already used today on this device\"}";
static const char FT_JSON_UNAVAILABLE[] PROGMEM =
    "{\"ok\":false,\"used\":false,\"error\":\"free trial is not available\"}";
static const char FT_JSON_NO_SLOT[] PROGMEM =
    "{\"ok\":false,\"used\":false,\"error\":\"no free voucher slot available — please try again later\"}";

// Lightweight GET /api/free-trial poll used by the portal to refresh the
// "free internet for payment" button without reloading the whole page (e.g.
// after the daily reset at Dhaka midnight, or when an active package ends).
void WebPortal::handleFreeTrialStatus(AsyncWebServerRequest *request)
{
    uint16_t minutes = 0;
    const bool avail = freeTrialAvailableFor(request, &minutes);
    char json[80];
    const int n = snprintf_P(json, sizeof(json),
                             PSTR("{\"ok\":true,\"available\":%s,\"minutes\":%u}"),
                             avail ? "true" : "false", (unsigned)minutes);
    if (n > 0 && (size_t)n < sizeof(json)) {
        request->send(200, "application/json", json);
    } else {
        request->send(200, "application/json",
                      "{\"ok\":true,\"available\":false}");
    }
}

void WebPortal::handleFreeTrial(AsyncWebServerRequest *request)
{
    // Cheap refusals first: they allocate nothing, so an already-connected or
    // already-used device gets the real answer even when heap is tight.
    const PortalSettings &ps = PortalManager::instance().settings();
    if (!runtimeOpenAp() || !PortalManager::freeTrialMinutesValid(ps.free_trial_min)) {
        sendFlashJson(request, 409, FT_JSON_UNAVAILABLE);
        return;
    }
    const uint32_t ip = (uint32_t)request->client()->remoteIP();
    uint8_t mac[6] = {0};
    bool have_mac = ClientTracker::instance().macForIp(ip, mac);
    if (!have_mac) {
        ClientTracker::instance().refresh(true);
        have_mac = ClientTracker::instance().macForIp(ip, mac);
    }
    if (!have_mac || macIsZero(mac)) {
        sendFlashJson(request, 400, FT_JSON_NO_DEVICE);
        return;
    }
    SessionManager &sm = SessionManager::instance();
    if (AuthState::instance().is_authenticated(ip) || sm.isMacLive(mac)) {
        sendFlashJson(request, 409, FT_JSON_ALREADY);
        return;
    }
    VoucherEngine &ve = VoucherEngine::instance();
    if (ve.hasUsedFreeTrial(mac)) {
        Serial.println(F("[PORTAL] free trial refused: device already used it"));
        sendFlashJson(request, 409, FT_JSON_USED);
        return;
    }
    // Low-heap guard: issuing the trial streams vouchers.json + the ledger to
    // LittleFS and creates a session record; fail soft so the portal can retry.
    // ~2.8 KB headroom is enough (the NAPT 64-entry table already takes ~1.6 KB
    // of the ~5 KB post-init heap, so the old 4.2 KB gate blocked normal use).
    if (ESP.getFreeHeap() < 2800) {
        Serial.printf_P(PSTR("[PORTAL] free trial deferred: low heap (%u)\n"),
                        (unsigned)ESP.getFreeHeap());
        sendFlashJson(request, 503, FT_JSON_LOW_HEAP);
        return;
    }
    const uint16_t minutes = ps.free_trial_min;
    // Attach the trial to the first configured package (id 1 by default); its
    // TTL is overridden per-voucher by `minutes`, so the package only labels
    // the generated PAYM voucher in the admin list/report.
    uint8_t pkg_id = 1;
    const PackageDef *pkg = PackageManager::instance().entryAt(0);
    if (pkg) pkg_id = (uint8_t)pkg->id;
    char code[10];
    if (!ve.generatePaymentTrial(pkg_id, mac, minutes, code)) {
        if (ve.hasUsedFreeTrial(mac)) {
            sendFlashJson(request, 409, FT_JSON_USED);
        } else {
            sendFlashJson(request, 503, FT_JSON_NO_SLOT);
        }
        return;
    }
    const uint32_t ttl_s = (uint32_t)minutes * 60UL;
    sm.adopt(ip, mac, pkg_id, ttl_s, SessionManager::ttlIsPausable(ttl_s));
    const char *pkg_name = pkg ? pkg->name : "Free Trial";
    Serial.printf_P(PSTR("[PORTAL] free trial granted minutes=%u ttl=%lu\n"),
                    (unsigned)minutes, (unsigned long)ttl_s);
    Logger::instance().log("[PORTAL] free trial granted (%u min)",
                           (unsigned)minutes);

    char json[224];
    char pkg_esc[48];
    json_escape(pkg_name, pkg_esc, sizeof(pkg_esc));
    const int n = snprintf_P(json, sizeof(json),
             PSTR("{\"ok\":true,\"voucher\":\"%s\",\"package\":\"%s\","
                  "\"ttl\":%lu,\"minutes\":%u,\"used\":true}"),
             code, pkg_esc, (unsigned long)ttl_s, (unsigned)minutes);
    if (n > 0 && (size_t)n < sizeof(json)) {
        request->send(200, "application/json", json);
    } else {
        request->send(200, "application/json", "{\"ok\":true,\"used\":true}");
    }
}

// ---------------------------------------------------------------------------
// GET /status — JSON session state polled by the portal page
// ---------------------------------------------------------------------------

void WebPortal::handleStatus(AsyncWebServerRequest *request)
{
    const uint32_t ip = (uint32_t)request->client()->remoteIP();
    // The portal JS reports a best-effort friendly device name ("Android
    // Phone", "Windows PC", ...) via /status?dn=... on its polls. ESP8266's
    // lwIP DHCP server does not expose DHCP hostnames.
    if (request->hasParam("dn")) {
        ClientTracker::instance().setNameForIp(
            ip, request->getParam("dn")->value().c_str());
    }
    // Re-attach MAC-bound sessions to the caller's current IP before answering
    // (device reconnect / DHCP IP change / offline detach).
    SessionManager::instance().reconcile();
    const bool authed = AuthState::instance().is_authenticated(ip);
    if (!authed) {
        request->send(200, "application/json",
                      "{\"authenticated\":false,\"remaining_seconds\":0,"
                      "\"session_active\":false}");
        return;
    }

    // Locate the authoritative session record so the portal can show the
    // package name, session start and expiry alongside the countdown.
    SessionManager &sm = SessionManager::instance();
    const SessionEntry *se = nullptr;
    for (uint32_t i = 0; i < SESSION_MAX_CLIENTS; ++i) {
        const SessionEntry *s = sm.entryAt(i);
        if (s && s->active && s->ip == ip && !SessionManager::isExpired(*s)) {
            se = s;
            break;
        }
    }

    uint32_t remaining = AuthState::instance().remaining_seconds(ip);
    uint32_t started_epoch = 0, expires_epoch = 0;
    char pkg_name[36] = "";
    uint16_t pkg_id = 0;
    if (se) {
        pkg_id = se->package_id;
        const PackageDef *pkg =
            PackageManager::instance().getById(se->package_id);
        if (pkg) {
            snprintf(pkg_name, sizeof(pkg_name), "%s", pkg->name);
        }
        started_epoch = SessionManager::startedEpoch(*se);
        expires_epoch = SessionManager::expiresEpoch(*se);
        const uint32_t srem = SessionManager::remainingSeconds(*se);
        if (srem == 0xFFFFFFFFu) {
            remaining = 0xFFFFFFFFu;   // unlimited
        } else if (remaining == 0xFFFFFFFFu || srem < remaining) {
            remaining = srem;          // follow the session record
        }
    }
    const bool unlimited = (remaining == 0xFFFFFFFFu);
    char pkg_esc[70];
    json_escape(pkg_name, pkg_esc, sizeof(pkg_esc));

    // Built in a request-scoped heap String (no ~300-byte stack JSON buffer).
    String body;
    body.reserve(300);
    body += "{\"authenticated\":true,\"remaining_seconds\":";
    body += String(unlimited ? -1L : (long)remaining);
    body += ",\"session_active\":true,\"package\":\"";
    body += pkg_esc;
    body += "\",\"package_id\":";
    body += String((unsigned)pkg_id);
    body += ",\"started_at\":";
    body += String((unsigned long)started_epoch);
    body += ",\"expires_at\":";
    body += String((unsigned long)expires_epoch);
    body += ",\"unlimited\":";
    body += unlimited ? "true" : "false";
    body += ",\"clock_valid\":";
    body += VoucherEngine::clockValid() ? "true" : "false";
    body += "}";
    sendOwnedJson(request, 200, "application/json", std::move(body));
}

// ---------------------------------------------------------------------------
// GET /api/packages — current package list (dynamic portal cards)
// Streamed via AsyncResponseStream (small footprint).
// ---------------------------------------------------------------------------

void WebPortal::handlePackages(AsyncWebServerRequest *request)
{
    PackageManager &pm = PackageManager::instance();
    // Default package list JSON is ~596 B; keep the reserve tight so the
    // portal can load it while only ~2.9 KB heap is free (2 clients).
    String body;
    body.reserve(704);
    body += "{\"packages\":[";
    char esc[96];
    for (uint32_t i = 0; i < pm.count(); ++i) {
        const PackageDef *pkg = pm.entryAt(i);
        if (!pkg) {
            continue;
        }
        if (i > 0) {
            body += ",";
        }
        body += "{\"id\":";
        body += String((unsigned)pkg->id);
        body += ",\"name\":\"";
        json_escape(pkg->name, esc, sizeof(esc));
        body += esc;
        body += "\",\"ttl_minutes\":";
        body += String((unsigned long)pkg->ttl_minutes);
        body += ",\"unlimited\":";
        body += (pkg->ttl_minutes == 0) ? "true" : "false";
        body += ",\"price_taka\":";
        body += String((unsigned)pkg->price_taka);
        body += ",\"description\":\"";
        json_escape(pkg->description, esc, sizeof(esc));
        body += esc;
        body += "\",\"instructions\":\"";
        json_escape(pkg->instructions, esc, sizeof(esc));
        body += esc;
        body += "\"}";
    }
    body += "],\"total\":";
    body += String((unsigned)pm.count());
    body += "}\n";

    sendOwnedJson(request, 200, "application/json", std::move(body));
}

// ---------------------------------------------------------------------------
// POST /logout — customer disconnect (Phase 6)
// Clears the caller's session (AuthState + SessionManager) so their next DNS
// query lands back on the portal. No admin auth needed: worst case a client
// logs themselves out.
// ---------------------------------------------------------------------------

void WebPortal::handleLogout(AsyncWebServerRequest *request)
{
    const uint32_t ip = (uint32_t)request->client()->remoteIP();
    // End the session bound to this device's MAC (with IP fallback) and clear
    // its AuthState entry so the next DNS query lands back on the portal.
    uint8_t mac[6] = {0};
    bool have_mac = ClientTracker::instance().macForIp(ip, mac);
    if (!have_mac) {
        ClientTracker::instance().refresh(true);
        have_mac = ClientTracker::instance().macForIp(ip, mac);
    }
    SessionManager::instance().terminateClient(ip, have_mac ? mac : nullptr);
    Serial.printf("[PORTAL] client %s logged out\n",
                  request->client()->remoteIP().toString().c_str());
    request->send(200, "application/json",
                  "{\"ok\":true,\"message\":\"disconnected\"}");
}

// ---------------------------------------------------------------------------
// Captive-portal detection probes (Chrome/Android, iOS/macOS).
// OS captive-portal detectors need SPECIFIC response bodies, not HTML:
//   • Apple  → /hotspot-detect.html must return the WISPr XML document with
//              "CaptivePortal">true</> so iOS shows the auto "Sign In" banner.
//   • Android→ /generate_204 must return 204 ONLY when there is no portal;
//              any 200/redirect triggers the "Sign in to network" notification.
//              We return a 302 redirect to the portal root — the reliable way
//              to make Android pop the notification automatically.
//   • Windows→ /ncsi.txt /connecttest.txt: 200 with a specific text body
//              ("Microsoft NCSI" / "success") when no portal; anything else
//              triggers the network-band popup. We 302 to the portal.
// Authenticated clients get the "no portal" answers (204 / 200 bodies) so
// their devices stop nagging them.
// ---------------------------------------------------------------------------

// WISPr XML for Apple captive-network-assistant detection.
static const char CAPTIVE_WISPR[] PROGMEM =
    "<WISPrLoginState><CaptivePortal>true</CaptivePortal></WISPrLoginState>";

// "No portal" answer bodies (must match what each OS expects).
// Windows NCSI /connecttest.txt MUST be exactly "Microsoft Connect Test" or
// Windows keeps believing a captive portal is present. Firefox's
// /success.txt expects "success".
static const char NCSI_NO_PORTAL[]       PROGMEM = "Microsoft NCSI";
static const char CONNECTTEST_SUCCESS[]  PROGMEM = "Microsoft Connect Test";
static const char FIREFOX_SUCCESS[]      PROGMEM = "success";
// Apple's captive-network-assistant treats /hotspot-detect.html as "no portal"
// ONLY when the body contains "Success"; the WISPr XML is for the captive case.
static const char APPLE_SUCCESS[] PROGMEM =
    "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";

void WebPortal::handleProbe(AsyncWebServerRequest *request)
{
    const String uri = request->url().substring(0, request->url().indexOf('?'));
    const uint32_t ip = (uint32_t)request->client()->remoteIP();
    SessionManager::instance().reconcile();
    const bool authed = AuthState::instance().is_authenticated(ip);
    // PROGMEM bodies above must be copied into RAM before send(): the async
    // web server treats the content pointer as a normal RAM string (unaligned
    // flash reads raise Exception 3).
    char body[80];

    if (authed) {
        if (ESP.getFreeHeap() < 1300) {
            Serial.printf("[HTTP] probe abort heap=%u (authed)\n",
                          (unsigned)ESP.getFreeHeap());
            request->abort();
            return;
        }
        // No portal to sign into: answer the "clean" body for each OS so the
        // device concludes there is no captive portal and stops prompting.
        if (uri == "/generate_204" || uri == "/gen_204") {
            request->send(204);
        } else if (uri == "/ncsi.txt") {
            strcpy_P(body, NCSI_NO_PORTAL);
            request->send(200, "text/plain", body);
        } else if (uri == "/connecttest.txt") {
            strcpy_P(body, CONNECTTEST_SUCCESS);
            request->send(200, "text/plain", body);
        } else if (uri == "/redirect") {
            // Windows 11 NCSI /redirect fallback — clean "no portal" answer.
            strcpy_P(body, CONNECTTEST_SUCCESS);
            request->send(200, "text/plain", body);
        } else if (uri == "/canonical.html" ||
                   uri == "/connectivity-check.html") {
            // Firefox/Ubuntu connectivity probes: 204 means "no portal".
            request->send(204);
        } else if (uri == "/success.txt") {
            // Firefox's detectportal.firefox.com/success.txt expects "success".
            strcpy_P(body, FIREFOX_SUCCESS);
            request->send(200, "text/plain", body);
        } else if (uri == "/hotspot-detect.html" ||
                   uri == "/library/test/success.html" ||
                   uri == "/success.html") {
            // Apple: plain success page → device concludes there is no portal.
            strcpy_P(body, APPLE_SUCCESS);
            request->send(200, "text/html", body);
        } else {
            // Unknown probe path from an authenticated client: do NOT serve
            // the portal page (that would keep the OS thinking a portal is
            // still present). A bare 204 is a neutral "nothing here" answer.
            request->send(204);
        }
        return;
    }

    // Unauthenticated: advertise the portal.
    if (uri == "/hotspot-detect.html" || uri == "/library/test/success.html" ||
        uri == "/success.txt" || uri == "/success.html") {
        // Apple: WISPr XML (CaptivePortal=true) → auto "Sign In" banner.
        if (ESP.getFreeHeap() < 1300) {
            Serial.printf("[HTTP] probe abort heap=%u (apple)\n",
                          (unsigned)ESP.getFreeHeap());
            request->abort();
            return;
        }
        strcpy_P(body, CAPTIVE_WISPR);
        request->send(200, "text/xml", body);
        return;
    }
    // Windows 11 NCSI probes /redirect first; serving the portal page directly
    // (handleRoot) still marks the network as captive, while the explicit
    // probes below redirect to the portal root. Firefox/Ubuntu probes
    // (/canonical.html, /connectivity-check.html) also land on the portal.
    // Everything else (generate_204, ncsi.txt, connecttest.txt, hotspot-detect
    // via other probes): 302 to the portal root (or the admin panel in WPA2
    // password mode). Android/Windows treat a 302 Location as "portal present"
    // and raise the sign-in prompt automatically. Uses the lean response so
    // the probe still succeeds at very low heap.
    String target = "http://";
    target += WiFi.softAPIP().toString();
    target += runtimeOpenAp() ? "/" : "/admin";
    if (!sendLeanRedirect(request, 302, target.c_str())) {
        Serial.printf("[HTTP] probe abort heap=%u (redirect)\n",
                      (unsigned)ESP.getFreeHeap());
    }
}