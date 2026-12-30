/*
 * ============================================================================
 * FAMHOTSPOT — AdminAuth.cpp  (Phase 10)
 * ----------------------------------------------------------------------------
 * SHA-256 is implemented inline (FIPS 180-4) — the ESP8266 Arduino core does
 * not bundle a hash library, and adding one is not worth the footprint here.
 * Everything else follows the project style: manual JSON, fixed tables,
 * atomic .tmp→rename persistence.
 * ============================================================================
 */

#include "pch.h"
#include <LittleFS.h>
#include <ctype.h>   // isxdigit

#include "auth/AdminAuth.h"
#include "core/TimeManager.h"

#define ADMIN_JSON_PATH   "/config/admin.json"
#define ADMIN_TMP_PATH    "/config/admin.json.tmp"
#define ADMIN_SESS_PATH   "/config/admin_sessions.json"
#define ADMIN_SESS_TMP    "/config/admin_sessions.json.tmp"

#define ADMIN_RATE_WINDOW_MS   60000UL   // 10 attempts per 60 s
#define ADMIN_RATE_MAX         10

// ---------------------------------------------------------------------------
// Minimal SHA-256 (FIPS 180-4). Public domain-style reference implementation.
// ---------------------------------------------------------------------------
namespace {

struct Sha256Ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    uint32_t datalen;
};

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256Transform(Sha256Ctx *ctx, const uint8_t data[64])
{
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)data[i * 4] << 24) | ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) | (uint32_t)data[i * 4 + 3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2];
    uint32_t d = ctx->state[3], e = ctx->state[4], f = ctx->state[5];
    uint32_t g = ctx->state[6], h = ctx->state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c;
    ctx->state[3] += d; ctx->state[4] += e; ctx->state[5] += f;
    ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256Init(Sha256Ctx *ctx)
{
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

static void sha256Update(Sha256Ctx *ctx, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256Transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256Final(Sha256Ctx *ctx, uint8_t hash[32])
{
    uint32_t i = ctx->datalen;

    // Padding: 0x80 then zeros until 56 mod 64, then 8-byte big-endian length.
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) {
            ctx->data[i++] = 0x00;
        }
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) {
            ctx->data[i++] = 0x00;
        }
        sha256Transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8;
    for (int b = 0; b < 8; ++b) {
        ctx->data[56 + b] = (uint8_t)(ctx->bitlen >> (56 - 8 * b));
    }
    sha256Transform(ctx, ctx->data);

    for (int w = 0; w < 8; ++w) {
        hash[w * 4]     = (uint8_t)(ctx->state[w] >> 24);
        hash[w * 4 + 1] = (uint8_t)(ctx->state[w] >> 16);
        hash[w * 4 + 2] = (uint8_t)(ctx->state[w] >> 8);
        hash[w * 4 + 3] = (uint8_t)(ctx->state[w]);
    }
}

} // namespace

void AdminAuth::hashPassword(const char *salt, const char *password,
                             char out[65])
{
    Sha256Ctx ctx;
    sha256Init(&ctx);
    sha256Update(&ctx, reinterpret_cast<const uint8_t *>(salt), strlen(salt));
    sha256Update(&ctx, reinterpret_cast<const uint8_t *>(password),
                 strlen(password));
    uint8_t hash[32];
    sha256Final(&ctx, hash);
    for (int i = 0; i < 32; ++i) {
        snprintf(out + i * 2, 3, "%02x", hash[i]);
    }
    out[64] = '\0';
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

AdminAuth::AdminAuth()
    : m_session_count(0)
    , m_blocked_count(0)
    , m_fs_ok(false)
{
    memset(m_attempts, 0, sizeof(m_attempts));
    memset(m_sessions, 0, sizeof(m_sessions));
    memset(m_blocked, 0, sizeof(m_blocked));
    // Default salt + hash of "admin" (computed at first begin() if no file).
    snprintf(m_salt, sizeof(m_salt), "famhotspot00000");
    memset(m_hash, 0, sizeof(m_hash));
}

AdminAuth &AdminAuth::instance()
{
    static AdminAuth s_instance;
    return s_instance;
}

void AdminAuth::begin()
{
    m_fs_ok = LittleFS.begin();
    if (!m_fs_ok) {
        Serial.println(F("[ADMIN] LittleFS unavailable — auth disabled"));
        return;
    }

    if (!loadFromFile()) {
        // First boot: default password "admin" — hash it and persist.
        hashPassword(m_salt, "admin", m_hash);
        if (saveToFile()) {
            Serial.println(F("[ADMIN] admin store created — DEFAULT PASSWORD "
                             "\"admin\" (change it in the admin dashboard!)"));
        } else {
            Serial.println(F("[ADMIN] WARNING: could not persist admin store"));
        }
    } else {
        Serial.println(F("[ADMIN] admin credentials loaded"));
    }
    loadSessions();
}

// ---------------------------------------------------------------------------
// Session-token persistence (survive reboots within the 1-day window)
// ---------------------------------------------------------------------------

bool AdminAuth::saveSessions() const
{
    File tmp = LittleFS.open(ADMIN_SESS_TMP, "w");
    if (!tmp) {
        return false;
    }
    for (uint8_t i = 0; i < m_session_count; ++i) {
        const SessionToken &s = m_sessions[i];
        if (s.token[0] == '\0') {
            continue;
        }
        tmp.printf("%s %lu\n", s.token, (unsigned long)s.expires_epoch);
    }
    tmp.close();
    if (LittleFS.exists(ADMIN_SESS_PATH)) {
        LittleFS.remove(ADMIN_SESS_PATH);
    }
    if (!LittleFS.rename(ADMIN_SESS_TMP, ADMIN_SESS_PATH)) {
        LittleFS.remove(ADMIN_SESS_TMP);
        return false;
    }
    return true;
}

void AdminAuth::loadSessions()
{
    m_session_count = 0;
    if (!LittleFS.exists(ADMIN_SESS_PATH)) {
        return;
    }
    File f = LittleFS.open(ADMIN_SESS_PATH, "r");
    if (!f) {
        return;
    }
    const uint64_t now_us = micros64();
    const bool clock_ok = TimeManager::instance().isValid();
    const uint32_t now_epoch = clock_ok ? TimeManager::instance().epoch() : 0;
    char line[96];
    while (m_session_count < ADMIN_MAX_SESSIONS &&
           f.readBytesUntil('\n', line, sizeof(line) - 1) > 0) {
        line[sizeof(line) - 1] = '\0';
        char tok[40] = "";
        unsigned long exp = 0;
        if (sscanf(line, "%39s %lu", tok, &exp) != 2) {
            continue;
        }
        if (strlen(tok) != 32) {
            continue;
        }
        bool ok = true;
        for (int i = 0; i < 32; ++i) {
            if (!isxdigit((unsigned char)tok[i])) {
                ok = false;
                break;
            }
        }
        if (!ok) {
            continue;
        }
        // Already expired by wall clock (if we know the time) — drop it.
        if (exp != 0 && clock_ok && now_epoch >= (uint32_t)exp) {
            continue;
        }
        SessionToken &s = m_sessions[m_session_count++];
        memset(&s, 0, sizeof(s));
        snprintf(s.token, sizeof(s.token), "%s", tok);
        s.expires_epoch = (uint32_t)exp;
        s.issued_us = now_us;
    }
    f.close();
    if (m_session_count > 0) {
        Serial.printf("[ADMIN] %u persisted admin session(s) restored\n",
                      (unsigned)m_session_count);
    }
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

static bool extractStrField(char *line, const char *key, char *dst, size_t sz)
{
    char *k = strstr(line, key);
    if (!k) return false;
    k = strchr(k + strlen(key), ':');
    if (!k) return false;
    char *q1 = strchr(k + 1, '"');
    if (!q1) return false;
    char *q2 = strchr(q1 + 1, '"');
    if (!q2) return false;
    size_t n = (size_t)(q2 - q1 - 1);
    if (n >= sz) n = sz - 1;
    memcpy(dst, q1 + 1, n);
    dst[n] = '\0';
    return true;
}

bool AdminAuth::loadFromFile()
{
    if (!LittleFS.exists(ADMIN_JSON_PATH)) {
        return false;
    }
    File f = LittleFS.open(ADMIN_JSON_PATH, "r");
    if (!f) {
        return false;
    }

    bool got_hash = false;
    bool got_salt = false;
    char line[160];
    while (f.readBytesUntil('\n', line, sizeof(line) - 1) > 0) {
        line[sizeof(line) - 1] = '\0';

        // MAC blocklist entries — the writer stores them as "blocked_N":"HEX12"
        // (one per line); accept any "blocked_"-prefixed key.
        char *bp = strstr(line, "\"blocked_");
        if (bp) {
            char *colon = strchr(bp, ':');
            if (colon) {
                char *q1 = strchr(colon + 1, '"');
                char *q2 = q1 ? strchr(q1 + 1, '"') : nullptr;
                if (q1 && q2) {
                    size_t n = (size_t)(q2 - q1 - 1);
                    if (n == 12 && m_blocked_count < ADMIN_MAX_BLOCKED_MACS) {
                        uint8_t m[6];
                        bool ok = true;
                        for (int i = 0; i < 6; ++i) {
                            char byte_hex[3] = { q1[1 + i * 2], q1[2 + i * 2], 0 };
                            if (!isxdigit((unsigned char)byte_hex[0]) ||
                                !isxdigit((unsigned char)byte_hex[1])) {
                                ok = false;
                                break;
                            }
                            m[i] = (uint8_t)strtoul(byte_hex, nullptr, 16);
                        }
                        if (ok) {
                            memcpy(m_blocked[m_blocked_count++], m, 6);
                        }
                    }
                }
            }
            continue;
        }
        if (extractStrField(line, "\"salt\"", m_salt, sizeof(m_salt))) {
            got_salt = true;
        }
        if (extractStrField(line, "\"hash\"", m_hash, sizeof(m_hash))) {
            got_hash = true;
        }
    }
    f.close();
    return got_hash && got_salt;
}

bool AdminAuth::saveToFile() const
{
    File tmp = LittleFS.open(ADMIN_TMP_PATH, "w");
    if (!tmp) {
        return false;
    }

    tmp.printf("{\"schema_version\":1,\"salt\":\"%s\",\"hash\":\"%s\"",
               m_salt, m_hash);
    for (uint32_t i = 0; i < m_blocked_count; ++i) {
        tmp.printf(",\"blocked_%u\":\"%02X%02X%02X%02X%02X%02X\"",
                   (unsigned)i,
                   m_blocked[i][0], m_blocked[i][1], m_blocked[i][2],
                   m_blocked[i][3], m_blocked[i][4], m_blocked[i][5]);
    }
    tmp.printf("}\n");
    tmp.close();

    if (LittleFS.exists(ADMIN_JSON_PATH)) {
        LittleFS.remove(ADMIN_JSON_PATH);
    }
    if (!LittleFS.rename(ADMIN_TMP_PATH, ADMIN_JSON_PATH)) {
        LittleFS.remove(ADMIN_TMP_PATH);
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Login + rate limiting
// ---------------------------------------------------------------------------

void AdminAuth::pruneAttempts()
{
    const uint32_t now = millis();
    for (int i = 0; i < ADMIN_MAX_ATTEMPT_IPS; ++i) {
        AttemptEntry &a = m_attempts[i];
        if (a.ip == 0) {
            continue;
        }
        if ((uint32_t)(now - a.window_start_ms) > ADMIN_RATE_WINDOW_MS) {
            memset(&a, 0, sizeof(a)); // window elapsed — reset the counter
        }
    }
}

void AdminAuth::pruneSessions()
{
    const uint64_t now_us = micros64();
    const bool clock_ok = TimeManager::instance().isValid();
    const uint32_t now_epoch = clock_ok ? TimeManager::instance().epoch() : 0;
    bool changed = false;
    for (uint8_t i = 0; i < m_session_count;) {
        const SessionToken &s = m_sessions[i];
        bool expired = false;
        if (s.issued_us != 0 && now_us > s.issued_us &&
            (now_us - s.issued_us) > ADMIN_SESSION_US) {
            expired = true;   // 1 day elapsed (wrap-free 64-bit monotonic)
        }
        if (!expired && clock_ok && s.expires_epoch != 0 &&
            now_epoch >= s.expires_epoch) {
            expired = true;   // wall-clock expiry reached (e.g. after reboot)
        }
        if (expired) {
            // Shift the tail down.
            for (uint8_t j = i; j + 1 < m_session_count; ++j) {
                m_sessions[j] = m_sessions[j + 1];
            }
            if (m_session_count > 0) {
                --m_session_count;
            }
            memset(&m_sessions[m_session_count], 0, sizeof(SessionToken));
            changed = true;
        } else {
            ++i;
        }
    }
    if (changed) {
        saveSessions();
    }
}

int AdminAuth::login(uint32_t client_ip, const char *password,
                     char *token_out, size_t token_sz)
{
    pruneAttempts();

    // --- rate limit: find/create this IP's slot ----------------------------
    AttemptEntry *slot = nullptr;
    for (int i = 0; i < ADMIN_MAX_ATTEMPT_IPS; ++i) {
        if (m_attempts[i].ip == client_ip) {
            slot = &m_attempts[i];
            break;
        }
        if (m_attempts[i].ip == 0 && !slot) {
            slot = &m_attempts[i];
        }
    }
    if (!slot) {
        // Table full — treat as rate-limited (defensive).
        return 2;
    }
    if (slot->ip == 0) {
        slot->ip = client_ip;
        slot->window_start_ms = millis();
        slot->count = 0;
    }
    if (slot->count >= ADMIN_RATE_MAX) {
        return 2; // too many attempts in the window
    }

    // --- verify password ----------------------------------------------------
    char candidate[65];
    hashPassword(m_salt, password ? password : "", candidate);
    ++slot->count;

    if (strcmp(candidate, m_hash) != 0) {
        Serial.printf("[ADMIN] login FAILED from IP %u (attempt %u)\n",
                      (unsigned)client_ip, (unsigned)slot->count);
        return 1;
    }

    // --- success: clear the attempt counter, issue a session token ----------
    memset(slot, 0, sizeof(*slot));

    pruneSessions();
    if (m_session_count >= ADMIN_MAX_SESSIONS) {
        // Drop the oldest slot to make room. (4 slots: tokens live in the
        // HttpOnly cookie so reloads/tabs share one; a fresh login evicts the
        // oldest token rather than failing. Kept small to save BSS for WPA2.)
        memmove(&m_sessions[0], &m_sessions[1],
                sizeof(SessionToken) * (m_session_count - 1));
        --m_session_count;
    }
    // 32 random hex chars (seeded from the RNG — not cryptographic, but
    // adequate for a LAN-only admin panel; documented limitation).
    for (int i = 0; i < 32; ++i) {
        token_out[i] = "0123456789abcdef"[random(16)];
    }
    token_out[32] = '\0';

    snprintf(m_sessions[m_session_count].token,
             sizeof(m_sessions[m_session_count].token), "%s", token_out);
    m_sessions[m_session_count].issued_us = micros64();
    m_sessions[m_session_count].expires_epoch = 0;
    if (TimeManager::instance().isValid()) {
        const uint32_t ep = TimeManager::instance().epoch();
        if (ep <= 0xFFFFFFFFu - (uint32_t)ADMIN_SESSION_SECONDS) {
            m_sessions[m_session_count].expires_epoch =
                ep + (uint32_t)ADMIN_SESSION_SECONDS;
        }
    }
    ++m_session_count;
    saveSessions();

    Serial.println(F("[ADMIN] login OK — session token issued (valid 24 h)"));
    return 0;
}

bool AdminAuth::checkToken(const char *token) const
{
    if (!token || !*token) {
        return false;
    }
    const_cast<AdminAuth *>(this)->pruneSessions();
    for (uint8_t i = 0; i < m_session_count; ++i) {
        if (strcmp(m_sessions[i].token, token) == 0) {
            return true;
        }
    }
    return false;
}

void AdminAuth::logout(const char *token)
{
    if (!token || !*token) {
        return;
    }
    for (uint8_t i = 0; i < m_session_count; ++i) {
        if (strcmp(m_sessions[i].token, token) == 0) {
            for (uint8_t j = i; j + 1 < m_session_count; ++j) {
                m_sessions[j] = m_sessions[j + 1];
            }
            --m_session_count;
            memset(&m_sessions[m_session_count], 0, sizeof(SessionToken));
            saveSessions();
            Serial.println(F("[ADMIN] logout — session revoked"));
            return;
        }
    }
}

bool AdminAuth::setPassword(const char *new_password)
{
    if (!new_password || strlen(new_password) < 4) {
        return false; // too weak
    }
    // Fresh salt on every change.
    for (int i = 0; i < 16; ++i) {
        m_salt[i] = "0123456789abcdef"[random(16)];
    }
    m_salt[16] = '\0';
    hashPassword(m_salt, new_password, m_hash);
    return saveToFile();
}

// ---------------------------------------------------------------------------
// MAC blocklist
// ---------------------------------------------------------------------------

bool AdminAuth::isBlocked(const uint8_t mac[6]) const
{
    for (uint8_t i = 0; i < m_blocked_count; ++i) {
        if (memcmp(m_blocked[i], mac, 6) == 0) {
            return true;
        }
    }
    return false;
}

bool AdminAuth::blockMac(const uint8_t mac[6])
{
    if (isBlocked(mac)) {
        return true;
    }
    if (m_blocked_count >= ADMIN_MAX_BLOCKED_MACS) {
        return false;
    }
    memcpy(m_blocked[m_blocked_count++], mac, 6);
    return saveToFile();
}

bool AdminAuth::unblockMac(const uint8_t mac[6])
{
    for (uint8_t i = 0; i < m_blocked_count; ++i) {
        if (memcmp(m_blocked[i], mac, 6) == 0) {
            for (uint8_t j = i; j + 1 < m_blocked_count; ++j) {
                memcpy(m_blocked[j], m_blocked[j + 1], 6);
            }
            --m_blocked_count;
            return saveToFile();
        }
    }
    return false;
}

uint32_t AdminAuth::blockedCount() const
{
    return m_blocked_count;
}

const uint8_t *AdminAuth::blockedAt(uint32_t index) const
{
    if (index >= m_blocked_count) {
        return nullptr;
    }
    return m_blocked[index];
}

uint32_t AdminAuth::liveSessions() const
{
    // pruneSessions() mutates; safe — diagnostics only.
    const_cast<AdminAuth *>(this)->pruneSessions();
    return const_cast<AdminAuth *>(this)->m_session_count;
}