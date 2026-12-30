/*
 * ============================================================================
 * FAMHOTSPOT — WebUtil  (lean direct-write HTTP responses, heap-safe)
 * ----------------------------------------------------------------------------
 * Why this exists:
 *   ESPAsyncWebServer 3.12.1 has two built-in ways to send a response:
 *
 *   1) request->send(code, type, content) -> AsyncBasicResponse
 *      Copies `content` into a String, then writes it straight into AsyncTCP's
 *      send buffer. No streaming scratch buffer, but it always makes a second
 *      full copy of the body.
 *
 *   2) request->sendChunked(...) / AsyncAbstractResponse
 *      Avoids buffering a whole file, BUT lazily allocates a per-response
 *      scratch buffer of ASYNC_RESPONCE_BUFF_SIZE = 2 * TCP_MSS = 1072 B on
 *      the heap (WebResponses.cpp write_send_buffs) and keeps it for the whole
 *      transfer. With ~8 KB free heap that costs a lot: a portal page load +
 *      its parallel boot API fetches (4 chunked JSON + 1 chunked HTML) needed
 *      5 x 1072 B of scratch at the same time and could run the heap dry.
 *
 * The two response classes below subclass the PUBLIC AsyncWebServerResponse
 * API (same lifecycle the library uses internally) but write directly into
 * AsyncTCP's send buffer:
 *
 *   LeanFileResponse  - streams a LittleFS file in <=128 B stack slices with
 *                       exact Content-Length. No per-response scratch buffer,
 *                       no whole-file heap buffer, no chunked encoding.
 *   LeanJsonResponse  - takes ownership of an already-built JSON String
 *                       (moved, no second copy) and writes it directly.
 *
 * Both use the standard response state machine (_state, _respond, _ack) so
 * ESPAsyncWebServer still owns closing the connection after the final ACK.
 * ============================================================================
 */

#pragma once

#include <Arduino.h>
#include <LittleFS.h>
#include <ESPAsyncWebServer.h>
#include <new>
#include <memory>
#include <utility>
#include "sys/SystemMonitor.h"

// ---------------------------------------------------------------------------
// LeanResponse — shared direct-write state machine (see AsyncBasicResponse in
// the library for the reference implementation this mirrors).
// ---------------------------------------------------------------------------
class LeanResponse : public AsyncWebServerResponse {
protected:
    // Per-call queue budget. AsyncClient::add() copies bytes into fresh lwIP
    // pbufs allocated on the heap; filling the whole TCP send window (~2.9 KB)
    // in one go ties up that much heap until the client ACKs, which leaves no
    // room for the next request's header parsing (OOM aborts in
    // AsyncWebServerRequest::_parseReqHeader). Keeping each flush to 512 B
    // bounds the heap held by any single response (v24o) while still being fast.
    static const size_t kQueueCap = 512;

    String _assembled;          // response head bytes awaiting queueing
    size_t _headerOffset = 0;
    bool   _valid = false;

    // Queue whatever fits into AsyncTCP's send buffer (up to kQueueCap bytes),
    // then flush it once. Called from _respond() and from _ack() (TCP
    // window/poll callbacks).
    size_t writeNext(AsyncWebServerRequest *request, size_t ackLen)
    {
        _ackedLength += ackLen;
        AsyncClient *client = request->client();
        size_t queued = 0;
        size_t budget = kQueueCap;
        bool needSend = false;

        // --- HTTP head -----------------------------------------------------
        if (_state == RESPONSE_HEADERS) {
            const size_t total = _assembled.length();
            if (_headerOffset < total) {
                size_t want = total - _headerOffset;
                if (want > budget) want = budget;
                const size_t w = client->add(
                    _assembled.c_str() + _headerOffset, want);
                _headerOffset += w;
                _writtenLength += w;
                queued += w;
                budget -= w;
                needSend = (w > 0);
            }
            if (_headerOffset < total) {
                if (needSend && !client->send()) {
                    _state = RESPONSE_FAILED;
                    client->close();
                }
                return queued;
            }
            _state = RESPONSE_CONTENT;
            _assembled = String();      // release header scratch early
        }

        // --- Body ----------------------------------------------------------
        if (_state == RESPONSE_CONTENT && budget > 0) {
            bool done = false;
            bool ok = true;
            const size_t added = queueBody(client, done, ok, budget);
            _writtenLength += added;
            queued += added;
            if (added > 0) {
                needSend = true;
            }
            if (!ok) {
                if (needSend) {
                    client->send();
                }
                _state = RESPONSE_FAILED;
                client->close();
                return queued;
            }
            if (done) {
                _state = RESPONSE_END;
                needSend = true;        // flush (also covers empty bodies)
            }
        }

        if (needSend && _state != RESPONSE_FAILED) {
            if (!client->send()) {
                _state = RESPONSE_FAILED;
                client->close();
                return queued;
            }
        }

        if (_state == RESPONSE_WAIT_ACK) {
            _state = RESPONSE_END;
        }
        return queued;
    }

    // Queue up to `budget` body bytes into the TCP send buffer via
    // client->add() (no tcp_output here). Set done when the body is complete,
    // ok=false on a fatal file/stream error. Implementations should release
    // their owned buffers/file handles as soon as done is reached.
    virtual size_t queueBody(AsyncClient *client, bool &done, bool &ok,
                             size_t budget) = 0;

    void initResponse(int code, const char *contentType,
                      const char *contentEncoding = nullptr)
    {
        _code = code;
        _contentType = contentType;
        addHeader("Connection", "close", false);
        if (contentEncoding && contentEncoding[0]) {
            addHeader("Content-Encoding", contentEncoding, false);
            addHeader("Vary", "Accept-Encoding", false);
        }
    }

public:
    LeanResponse() : AsyncWebServerResponse() {}

    bool _sourceValid() const final { return _valid; }

    void _respond(AsyncWebServerRequest *request) final
    {
        _state = RESPONSE_HEADERS;
        _assembleHead(_assembled, request->version());
        _headerOffset = 0;
        writeNext(request, 0);
    }

    size_t _ack(AsyncWebServerRequest *request, size_t len, uint32_t time) final
    {
        (void)time;
        return writeNext(request, len);
    }
};

// ---------------------------------------------------------------------------
// LeanFileResponse — LittleFS file streamed with a small stack buffer.
// ---------------------------------------------------------------------------
class LeanFileResponse : public LeanResponse {
private:
    File   _file;
    size_t _size;
    size_t _pos;

public:
    LeanFileResponse(int code, const char *contentType, File &file,
                     const char *contentEncoding = nullptr)
        : LeanResponse()
        , _file(file)
        , _size(file.size())
        , _pos(0)
    {
        initResponse(code, contentType, contentEncoding);
        _contentLength = _size;
        _sendContentLength = true;
        _valid = (bool)_file;
    }

protected:
    size_t queueBody(AsyncClient *client, bool &done, bool &ok,
                     size_t budget) final
    {
        ok = true;
        done = false;
        size_t queued = 0;
        char buf[128];

        while (_pos < _size && budget > 0) {
            const size_t room = client->space();
            if (room == 0) {
                break;
            }
            size_t want = _size - _pos;
            if (want > sizeof(buf)) want = sizeof(buf);
            if (want > room) want = room;
            if (want > budget) want = budget;

            if (_file.position() != _pos && !_file.seek(_pos)) {
                ok = false;
                break;
            }
            const int n = _file.read((uint8_t *)buf, want);
            if (n <= 0) {
                ok = false;
                break;
            }
            const size_t w = client->add(buf, (size_t)n);
            if (w > 0) {
                _pos += w;
                queued += w;
                if (w <= budget) budget -= w; else budget = 0;
            }
            if (w < (size_t)n) {
                // TCP send buffer (or lwIP segment pool) is full. The next
                // _ack()/poll re-seeks the file to _pos and continues.
                break;
            }
        }

        done = (_pos >= _size);
        if (done || !ok) {
            _file.close();          // release the FS handle as soon as idle
        }
        return queued;
    }
};

// ---------------------------------------------------------------------------
// LeanJsonResponse — owns an in-memory body (moved in, no copy) and writes it
// directly into AsyncTCP's send buffer.
// ---------------------------------------------------------------------------
class LeanJsonResponse : public LeanResponse {
private:
    String _body;
    size_t _pos;

public:
    LeanJsonResponse(int code, const char *contentType, String &&body)
        : LeanResponse()
        , _body(std::move(body))
        , _pos(0)
    {
        initResponse(code, contentType);
        _contentLength = _body.length();
        _sendContentLength = true;
        _valid = true;
    }

protected:
    size_t queueBody(AsyncClient *client, bool &done, bool &ok,
                     size_t budget) final
    {
        ok = true;
        const size_t total = _body.length();
        if (_pos >= total) {
            done = true;
            return 0;
        }
        size_t want = total - _pos;
        if (want > budget) want = budget;
        const size_t w = client->add(_body.c_str() + _pos, want);
        _pos += w;
        done = (_pos >= total);
        if (done) {
            _body = String();   // move-assign empty: frees the body buffer now
        }
        return w;
    }
};

// ---------------------------------------------------------------------------
// LeanBufferResponse — owns a heap buffer (malloc'ed by the caller) and writes
// it directly into AsyncTCP's send buffer without copying it into a String.
// Used by ChunkedJson for small/medium bodies so the response needs no
// 1072 B chunk-stream scratch and no second full copy of the body.
// ---------------------------------------------------------------------------
class LeanBufferResponse : public LeanResponse {
private:
    char  *_buf;
    size_t _len;
    size_t _pos;

public:
    LeanBufferResponse(int code, const char *contentType, char *buf, size_t len)
        : LeanResponse()
        , _buf(buf)
        , _len(len)
        , _pos(0)
    {
        initResponse(code, contentType);
        _contentLength = _len;
        _sendContentLength = true;
        _valid = (_buf != nullptr);
    }

    ~LeanBufferResponse() override
    {
        if (_buf) {
            free(_buf);
            _buf = nullptr;
        }
    }

protected:
    size_t queueBody(AsyncClient *client, bool &done, bool &ok,
                     size_t budget) final
    {
        ok = true;
        if (!_buf || _pos >= _len) {
            done = true;
            return 0;
        }
        size_t want = _len - _pos;
        if (want > budget) want = budget;
        const size_t w = client->add(_buf + _pos, want);
        _pos += w;
        done = (_pos >= _len);
        if (done) {
            // All bytes are copied into lwIP pbufs; the heap buffer is no
            // longer needed while waiting for the final ACK.
            free(_buf);
            _buf = nullptr;
        }
        return w;
    }
};

// Send a JSON body that the caller built (passed as std::move(body)).
// If the response object itself cannot be allocated we must NOT try to send a
// 503 through the library: request->send() allocates AsyncBasicResponse +
// headers, and at that point heap is so low that operator new throws OOM and
// aborts the chip. Aborting the connection costs no heap and the client
// simply retries on its next refresh.
inline bool sendOwnedJson(AsyncWebServerRequest *request, int code,
                          const char *contentType, String &&body)
{
    SystemMonitor::instance().sampleHeap();
    // Constructing the response (object + header strings + assembled head)
    // needs roughly 400-500 B on top of the body. The body is already
    // allocated at this point, so only the response overhead has to fit.
    if (ESP.getFreeHeap() < 1000) {
        request->abort();
        return false;
    }
    LeanJsonResponse *resp =
        new (std::nothrow) LeanJsonResponse(code, contentType, std::move(body));
    if (!resp) {
        request->abort();
        return false;
    }
    request->send(resp);
    return true;
}

// Send a JSON body from an owned malloc'ed buffer (takes ownership; freed
// when the response finishes or immediately on failure). No copy, no chunk
// scratch buffer.
inline bool sendOwnedBuffer(AsyncWebServerRequest *request, int code,
                            const char *contentType, char *body, size_t len)
{
    SystemMonitor::instance().sampleHeap();
    if (ESP.getFreeHeap() < 900) {
        if (body) free(body);
        request->abort();
        return false;
    }
    LeanBufferResponse *resp =
        new (std::nothrow) LeanBufferResponse(code, contentType, body, len);
    if (!resp) {
        if (body) free(body);
        request->abort();
        return false;
    }
    request->send(resp);
    return true;
}

// Stream a LittleFS file to the client as an HTML response, heap-safe.
// Returns true when the file was opened and the lean response installed.
inline bool sendHtmlFile(AsyncWebServerRequest *request, const char *path)
{
    SystemMonitor::instance().sampleHeap();
    // Below this heap level even opening the file / assembling the response
    // head can fail half-way. Abort the connection (no allocation) instead of
    // risking an OOM abort; the browser retries on reload. The lean file
    // response object + header strings + assembled head need roughly 400 B,
    // so 2100 B keeps a safe margin while still working on a WPA2 SoftAP
    // (which leaves only ~3.0-3.4 KB free heap).
    if (ESP.getFreeHeap() < 2100) {
        request->abort();
        return false;
    }
    // Prefer a pre-compressed sibling (path + ".gz", built by the buildfs
    // script) when the browser accepts gzip: admin.html drops from 193 KB to
    // ~50 KB and index.html from 63 KB to ~17 KB. That is ~4x fewer TCP
    // fragments/pbuf turnarounds and much less time holding response state in
    // the tiny heap. Browsers always send Accept-Encoding: gzip; plain HTTP
    // clients (curl, OS probes) fall back to the uncompressed file.
    const char *encoding = nullptr;
    char gzpath[64];
    const AsyncWebHeader *ae = request->getHeader("Accept-Encoding");
    if (ae && ae->value().indexOf("gzip") >= 0) {
        snprintf(gzpath, sizeof(gzpath), "%s.gz", path);
        if (LittleFS.exists(gzpath)) {
            path = gzpath;
            encoding = "gzip";
        }
    }
    if (!LittleFS.exists(path)) {
        request->send(500, "text/plain", "file not found");
        return false;
    }
    File f = LittleFS.open(path, "r");
    if (!f) {
        request->send(500, "text/plain", "open failed");
        return false;
    }
    LeanFileResponse *resp = new (std::nothrow)
        LeanFileResponse(200, "text/html; charset=utf-8", f, encoding);
    if (!resp) {
        request->abort();
        return false;
    }
    request->send(resp);
    return true;
}

// ---------------------------------------------------------------------------
// LeanChunkResponse — chunked transfer encoding written straight into
// AsyncTCP's send buffer in <=128 B fragments. Same idea as LeanFileResponse,
// but for generated streams (client lists, voucher lists, history, log, ...).
// Avoids the library's 1072 B per-response chunk scratch buffer, which is
// too large for the admin UI when the WPA2 SoftAP leaves only ~3.3 KB heap.
// ---------------------------------------------------------------------------
class LeanChunkSource {
public:
    virtual ~LeanChunkSource() {}
    // Fill up to max_len bytes; return 0 to mark end-of-stream.
    virtual size_t fill(uint8_t *out, size_t max_len) = 0;
};

class LeanChunkResponse : public LeanResponse {
private:
    std::shared_ptr<LeanChunkSource> _src;
    bool _eof;

public:
    LeanChunkResponse(const char *contentType,
                      std::shared_ptr<LeanChunkSource> src)
        : LeanResponse()
        , _src(std::move(src))
        , _eof(false)
    {
        initResponse(200, contentType);
        _contentLength = 0;
        _sendContentLength = false;
        _chunked = true;
        _valid = (bool)_src;
    }

protected:
    size_t queueBody(AsyncClient *client, bool &done, bool &ok,
                     size_t budget) final
    {
        ok = true;
        done = false;
        static const char kHex[] = "0123456789abcdef";
        size_t queued = 0;
        char frame[136];   // 4 hex + CRLF + <=128 data + CRLF

        if (!_src) {
            done = true;
            return 0;
        }

        while (true) {
            const size_t room = client->space();
            if (!_eof) {
                // Need room for at least one frame header/footer + some data.
                if (room < 24 || budget < 24) {
                    break;
                }
                size_t want = sizeof(frame) - 8;
                if (want > 128) want = 128;
                if (want > room - 8) want = room - 8;
                if (want > budget - 8) want = budget - 8;
                const size_t n = _src->fill((uint8_t *)frame + 6, want);
                if (n == 0) {
                    _eof = true;
                    continue;   // emit the terminating chunk below
                }
                frame[0] = kHex[(n >> 12) & 0xF];
                frame[1] = kHex[(n >> 8) & 0xF];
                frame[2] = kHex[(n >> 4) & 0xF];
                frame[3] = kHex[n & 0xF];
                frame[4] = '\r';
                frame[5] = '\n';
                frame[6 + n] = '\r';
                frame[7 + n] = '\n';
                const size_t w = client->add(frame, n + 8);
                queued += w;
                if (w <= budget) budget -= w; else budget = 0;
                if (w != n + 8) {
                    ok = false;   // should not happen: room >= n + 8
                    break;
                }
            } else {
                if (room < 5 || budget < 5) {
                    break;
                }
                const size_t w = client->add("0\r\n\r\n", 5);
                queued += w;
                done = true;
                break;
            }
        }
        if (done || !ok) {
            _src.reset();   // release the stream source once finished
        }
        return queued;
    }
};

inline bool sendLeanChunked(AsyncWebServerRequest *request,
                            const char *contentType,
                            std::shared_ptr<LeanChunkSource> src)
{
    SystemMonitor::instance().sampleHeap();
    // Response object + header strings + assembled head need ~400-500 B.
    if (ESP.getFreeHeap() < 800) {
        request->abort();
        return false;
    }
    LeanChunkResponse *resp =
        new (std::nothrow) LeanChunkResponse(contentType, std::move(src));
    if (!resp) {
        request->abort();
        return false;
    }
    request->send(resp);
    return true;
}
