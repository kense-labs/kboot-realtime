// KBoot Realtime — Pure-K Redis RESP2 client, WakeHub (content-free wake +
// live event pub/sub fan-out for SSE streams), and RFC 6455 WebSocket framing.

namespace kboot_realtime;

import std;
import net;
import ffi;
import base64;
import json;
import kboot_ddd;
import kboot_http;

// Static aligned atomic spinlock protecting PresenceRegistry / WakeHub / WsHub across threads.
var g_rt_lock_buf: u8[16] = [0; 16];

fn rt_lock_addr() -> u64 {
    return (ffi::slice_ptr(g_rt_lock_buf[..]) + 7) & 0xFFFFFFFFFFFFFFF8;
}

fn rt_lock_acquire() {
    let p = rt_lock_addr();
    var spins: i32 = 0;
    while !ffi::atomic_cas_i64(p, 0, 1) {
        spins += 1;
        if spins > 64 {
            sleep_ms(0);
            spins = 0;
        }
    }
}

fn rt_lock_release() {
    ffi::atomic_store_i64(rt_lock_addr(), 0);
}

// ---------------------------------------------------------------------------
// Pure-K SHA-1 (RFC 3174 — required strictly for RFC 6455 WebSocket handshake)
// ---------------------------------------------------------------------------

struct Sha1 {
    h: u32[5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
    buf: u8[64] = [0; 64],
    buf_len: i64 = 0,
    total_bytes: u64 = 0,
}

fn sha1_block(st: Sha1&, blk: const u8[:]) {
    if blk.len < 64 { return; }
    var w: u32[80] = [0; 80];
    for i in 16 {
        let j = i * 4;
        w[i] = ((blk[j] as u32) << 24) | ((blk[j + 1] as u32) << 16) |
               ((blk[j + 2] as u32) << 8) | blk[j + 3];
    }
    for i in 16..80 {
        w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    var a = st.h[0]; var b = st.h[1]; var c = st.h[2]; var d = st.h[3]; var e = st.h[4];
    for i in 80 {
        var f: u32 = 0;
        var k: u32 = 0;
        if i < 20 { f = (b & c) | ((~b) & d); k = 0x5A827999; }
        else if i < 40 { f = b ^ c ^ d; k = 0x6ED9EBA1; }
        else if i < 60 { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        let temp = rotl(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rotl(b, 30); b = a; a = temp;
    }
    st.h[0] += a; st.h[1] += b; st.h[2] += c; st.h[3] += d; st.h[4] += e;
}

fn sha1(data: const u8[:]) -> u8[20] {
    var st = Sha1 { .. };
    var pos: i64 = 0;
    st.total_bytes = data.len as u64;
    while pos + 64 <= data.len {
        sha1_block(st, data[pos..pos + 64]);
        pos += 64;
    }
    while pos < data.len {
        st.buf[st.buf_len] = data[pos];
        st.buf_len += 1;
        pos += 1;
    }
    let bits = st.total_bytes * 8;
    st.buf[st.buf_len] = 0x80;
    st.buf_len += 1;
    if st.buf_len > 56 {
        while st.buf_len < 64 { st.buf[st.buf_len] = 0; st.buf_len += 1; }
        sha1_block(st, st.buf[..]);
        st.buf_len = 0;
    }
    while st.buf_len < 56 { st.buf[st.buf_len] = 0; st.buf_len += 1; }
    for i in 8 {
        let shift = (7 - i) * 8;
        st.buf[56 + i] = ((bits >> (shift as u64)) & 0xFF) as! u8;
    }
    sha1_block(st, st.buf[..]);
    var out: u8[20] = [0; 20];
    for i in 5 {
        let v = st.h[i];
        out[i * 4]     = ((v >> 24) & 0xFF) as! u8;
        out[i * 4 + 1] = ((v >> 16) & 0xFF) as! u8;
        out[i * 4 + 2] = ((v >> 8) & 0xFF) as! u8;
        out[i * 4 + 3] = (v & 0xFF) as! u8;
    }
    return out;
}

// ---------------------------------------------------------------------------
// RFC 6455 WebSocket Handshake & Frame Codec
// ---------------------------------------------------------------------------

let WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
let WS_OP_CONT: u8 = 0;
let WS_OP_TEXT: u8 = 1;
let WS_OP_BINARY: u8 = 2;
let WS_OP_CLOSE: u8 = 8;
let WS_OP_PING: u8 = 9;
let WS_OP_PONG: u8 = 10;
let WS_MAX_FRAME_BYTES: i64 = 4194304;
let RESP_MAX_BULK_BYTES: i64 = 16777216;
let REALTIME_MAX_MEMBERS: i64 = 4096;

fn is_valid_ws_key(key: const u8[:]) -> bool {
    if key.len != 24 { return false; }
    if key[22] != '=' || key[23] != '=' { return false; }
    for i in 22 {
        let c = key[i];
        let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
        if !ok { return false; }
    }
    return true;
}

fn header_has_token_ci(val: const u8[:], token: const u8[:]) -> bool {
    var pos: i64 = 0;
    while pos <= val.len {
        let comma = find(val[pos..], ",");
        let end = if comma < 0 { val.len } else { pos + comma };
        if kboot_http::eq_fold(trim(val[pos..end]), token) { return true; }
        if comma < 0 { break; }
        pos = end + 1;
    }
    return false;
}

fn append_sse_sanitized(out: u8[>..]&, s: const u8[:]) {
    for c in s {
        if c != '\r' && c != '\n' && c != 0 { out.push(c); }
    }
}

fn ws_accept_key(client_key: const u8[:], out: u8[>..]&) {
    var combined: u8[>..] = [];
    combined.append(trim(client_key));
    combined.append(WS_GUID);
    let dig = sha1(combined[..]);
    base64::encode(out, dig[..]);
}

fn ws_upgrade_response(client_key: const u8[:], out: u8[>..]&) {
    var accept: u8[>..] = [];
    ws_accept_key(client_key, accept);
    format(out,
        "HTTP/1.1 101 Switching Protocols\r\n",
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Sec-WebSocket-Accept: ", accept[..], "\r\n\r\n");
}

fn ws_encode_frame(opcode: u8, payload: const u8[:], out: u8[>..]&) {
    out.push(0x80 | (opcode & 0x0F)); // FIN = 1, server-to-client unmasked
    if payload.len < 126 {
        out.push(payload.len as! u8);
    } else if payload.len <= 65535 {
        out.push(126);
        out.push(((payload.len >> 8) & 0xFF) as! u8);
        out.push((payload.len & 0xFF) as! u8);
    } else {
        out.push(127);
        for i in 8 {
            let sh = (7 - i) * 8;
            out.push(((payload.len >> sh) & 0xFF) as! u8);
        }
    }
    out.append(payload);
}

fn ws_encode_pong(payload: const u8[:], out: u8[>..]&) {
    ws_encode_frame(WS_OP_PONG, payload, out);
}

fn ws_encode_close(code: i32, out: u8[>..]&) {
    var pay: u8[2] = [((code >> 8) & 0xFF) as! u8, (code & 0xFF) as! u8];
    ws_encode_frame(WS_OP_CLOSE, pay[..], out);
}

// Perform live HTTP -> RFC 6455 WebSocket upgrade over `req.sock` with optional Origin allowlist (CSWSH defense).
// Async-First primary overload (`kboot_http::Request` / `kboot_http::Response`)
fn ws_upgrade_request_with_origin(req: const kboot_http::Request&, resp: kboot_http::Response&,
                                  allowed_origin: const u8[:]) -> bool {
    if req.sock <= 0 { return false; }
    if !kboot_http::eq_fold(req.method[..req.method_len], "GET") { return false; }
    if !kboot_http::eq_fold(trim(kboot_http::header(req, "Upgrade")), "websocket") { return false; }
    if !header_has_token_ci(kboot_http::header(req, "Connection"), "upgrade") { return false; }
    if trim(kboot_http::header(req, "Sec-WebSocket-Version")) != "13" { return false; }
    if allowed_origin.len > 0 && !kboot_http::cors_allow_has_wildcard(allowed_origin) {
        let orig = trim(kboot_http::header(req, "Origin"));
        if orig.len == 0 || !kboot_http::cors_origin_allowed(orig, allowed_origin) { return false; }
    }
    let key = trim(kboot_http::header(req, "Sec-WebSocket-Key"));
    if !is_valid_ws_key(key) { return false; }
    var hs: u8[>..] = [];
    ws_upgrade_response(key, hs);
    if !net::write_all(req.sock, hs[..]) { return false; }
    let _ = net::set_timeout(req.sock, 0, 5000);
    resp.streamed = true;
    resp.handled = true;
    return true;
}

fn ws_upgrade_request(req: const kboot_http::Request&, resp: kboot_http::Response&) -> bool {
    return ws_upgrade_request_with_origin(req, resp, "");
}

// Sync overload (`kboot_http::RequestSync` / `kboot_http::ResponseSync`)
fn ws_upgrade_request_with_origin(req: const kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
                                  allowed_origin: const u8[:]) -> bool {
    if req.sock <= 0 { return false; }
    if req.http_version[..] != "HTTP/1.1" { return false; }
    if !kboot_http::eq_fold(req.method[..], "GET") { return false; }
    if !kboot_http::eq_fold(trim(kboot_http::req_header(req, "Upgrade")), "websocket") { return false; }
    if !header_has_token_ci(kboot_http::req_header(req, "Connection"), "upgrade") { return false; }
    if trim(kboot_http::req_header(req, "Sec-WebSocket-Version")) != "13" { return false; }
    if allowed_origin.len > 0 && !kboot_http::cors_allow_has_wildcard(allowed_origin) {
        let orig = trim(kboot_http::req_header(req, "Origin"));
        if orig.len == 0 || !kboot_http::cors_origin_allowed(orig, allowed_origin) { return false; }
    }
    let key = trim(kboot_http::req_header(req, "Sec-WebSocket-Key"));
    if !is_valid_ws_key(key) { return false; }
    var hs: u8[>..] = [];
    ws_upgrade_response(key, hs);
    if !net::write_all(req.sock, hs[..]) { return false; }
    // Clear reactor 5s read timeout so long-lived idle WebSocket connections stay open
    let _ = net::set_timeout(req.sock, 0, 5000);
    resp.streamed = true;
    resp.handled = true;
    return true;
}

// Perform live HTTP -> RFC 6455 WebSocket upgrade over `req.sock` (sync overload).
fn ws_upgrade_request(req: const kboot_http::RequestSync&, resp: kboot_http::ResponseSync&) -> bool {
    return ws_upgrade_request_with_origin(req, resp, "");
}

checkfree fn ws_is_valid_utf8(s: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < s.len {
        let b0 = s[i];
        if b0 < 0x80 {
            i += 1;
        } else if b0 >= 0xC2 && b0 <= 0xDF {
            if i + 1 >= s.len || (s[i + 1] & 0xC0) != 0x80 { return false; }
            i += 2;
        } else if b0 >= 0xE0 && b0 <= 0xEF {
            if i + 2 >= s.len { return false; }
            let b1 = s[i + 1]; let b2 = s[i + 2];
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 { return false; }
            if b0 == 0xE0 && b1 < 0xA0 { return false; }
            if b0 == 0xED && b1 >= 0xA0 { return false; } // Reject UTF-16 surrogates U+D800..U+DFFF
            i += 3;
        } else if b0 >= 0xF0 && b0 <= 0xF4 {
            if i + 3 >= s.len { return false; }
            let b1 = s[i + 1]; let b2 = s[i + 2]; let b3 = s[i + 3];
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 { return false; }
            if b0 == 0xF0 && b1 < 0x90 { return false; }
            if b0 == 0xF4 && b1 > 0x8F { return false; }
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

fn ws_write_locked(sock: i64, data: const u8[:]) -> bool {
    ws_tx_lock_acquire(sock);
    let ok = net::write_all(sock, data);
    ws_tx_lock_release(sock);
    return ok;
}

fn ws_send_text(sock: i64, text: const u8[:]) -> bool {
    var frame: u8[>..] = [];
    ws_encode_frame(WS_OP_TEXT, text, frame);
    return ws_write_locked(sock, frame[..]);
}

checkfree fn ws_is_valid_close_code(code: i32) -> bool {
    if code < 1000 || code >= 5000 { return false; }
    if code == 1004 || code == 1005 || code == 1006 || code == 1015 { return false; }
    if code >= 1016 && code < 3000 { return false; }
    return true;
}

// Read one complete (possibly fragmented) WebSocket message from `sock` using persistent `buf`.
// Auto-replies PONG on PING, echoes CLOSE on CLOSE, and sends CLOSE 1002/1009 on protocol/size violations.
// Returns opcode (>0) on text/binary message, WS_OP_CLOSE (8) on close, 0 on EOF/protocol error.
fn ws_recv_frame_ex(sock: i64, buf: u8[>..]&, require_masked: bool, payload_out: u8[>..]&) -> u8 {
    payload_out.clear();
    var msg_op: u8 = 0;
    var frag_buf: u8[>..] = [];
    var piece: u8[>..] = [];
    var frames_in_msg: i32 = 0;
    var ctrl_burst: i32 = 0;
    loop {
        var fin = false;
        var masked = false;
        var op: u8 = 0;
        piece.clear();
        let consumed = ws_decode_frame_ex(buf[..], WS_MAX_FRAME_BYTES, fin, masked, op, piece);
        if consumed == -2 {
            var close_f: u8[>..] = [];
            ws_encode_close(1009, close_f);
            let _ = ws_write_locked(sock, close_f[..]);
            return 0;
        }
        if consumed < 0 {
            var close_f: u8[>..] = [];
            ws_encode_close(1002, close_f);
            let _ = ws_write_locked(sock, close_f[..]);
            return 0;
        }
        if consumed > 0 {
            let rem = buf.len - consumed;
            for i in rem { buf[i] = buf[consumed + i]; }
            buf.resize(rem);
            if require_masked && !masked {
                var close_f: u8[>..] = [];
                ws_encode_close(1002, close_f);
                let _ = ws_write_locked(sock, close_f[..]);
                return 0;
            }
            if op == WS_OP_PING {
                ctrl_burst += 1;
                let ctrl_cap: i32 = if msg_op != 0 { 256 } else { 1024 };
                if ctrl_burst > ctrl_cap {
                    var close_f: u8[>..] = [];
                    ws_encode_close(1002, close_f);
                    let _ = ws_write_locked(sock, close_f[..]);
                    return 0;
                }
                var pong: u8[>..] = [];
                ws_encode_pong(piece[..], pong);
                let _ = ws_write_locked(sock, pong[..]);
                continue;
            }
            if op == WS_OP_PONG {
                ctrl_burst += 1;
                let ctrl_cap: i32 = if msg_op != 0 { 256 } else { 1024 };
                if ctrl_burst > ctrl_cap {
                    var close_f: u8[>..] = [];
                    ws_encode_close(1002, close_f);
                    let _ = ws_write_locked(sock, close_f[..]);
                    return 0;
                }
                continue;
            }
            if op == WS_OP_CLOSE {
                if piece.len == 1 {
                    var close_f: u8[>..] = [];
                    ws_encode_close(1002, close_f);
                    let _ = ws_write_locked(sock, close_f[..]);
                    return 0;
                }
                if piece.len >= 2 {
                    let code = (((piece[0] as i32) << 8) | piece[1]);
                    if !ws_is_valid_close_code(code) {
                        var close_f: u8[>..] = [];
                        ws_encode_close(1002, close_f);
                        let _ = ws_write_locked(sock, close_f[..]);
                        return 0;
                    }
                    if piece.len > 2 && !ws_is_valid_utf8(piece[2..]) {
                        var close_f: u8[>..] = [];
                        ws_encode_close(1007, close_f);
                        let _ = ws_write_locked(sock, close_f[..]);
                        return 0;
                    }
                }
                var close_f: u8[>..] = [];
                ws_encode_close(1000, close_f);
                let _ = ws_write_locked(sock, close_f[..]);
                payload_out.append(piece[..]);
                return WS_OP_CLOSE;
            }
            frames_in_msg += 1;
            if frames_in_msg > 256 {
                var close_f: u8[>..] = [];
                ws_encode_close(1002, close_f);
                let _ = ws_write_locked(sock, close_f[..]);
                return 0;
            }
            if op == WS_OP_CONT {
                if msg_op == 0 {
                    var close_f: u8[>..] = [];
                    ws_encode_close(1002, close_f);
                    let _ = ws_write_locked(sock, close_f[..]);
                    return 0;
                }
                if piece.len > WS_MAX_FRAME_BYTES - frag_buf.len {
                    var close_f: u8[>..] = [];
                    ws_encode_close(1009, close_f);
                    let _ = ws_write_locked(sock, close_f[..]);
                    return 0;
                }
                frag_buf.append(piece[..]);
                if fin {
                    if msg_op == WS_OP_TEXT && !ws_is_valid_utf8(frag_buf[..]) {
                        var close_f: u8[>..] = [];
                        ws_encode_close(1007, close_f);
                        let _ = ws_write_locked(sock, close_f[..]);
                        return 0;
                    }
                    payload_out.append(frag_buf[..]);
                    return msg_op;
                }
                continue;
            }
            // Data frame (TEXT / BINARY)
            if msg_op != 0 {
                var close_f: u8[>..] = [];
                ws_encode_close(1002, close_f);
                let _ = ws_write_locked(sock, close_f[..]);
                return 0;
            }
            if fin {
                if op == WS_OP_TEXT && !ws_is_valid_utf8(piece[..]) {
                    var close_f: u8[>..] = [];
                    ws_encode_close(1007, close_f);
                    let _ = ws_write_locked(sock, close_f[..]);
                    return 0;
                }
                payload_out.append(piece[..]);
                return op;
            }
            msg_op = op;
            frag_buf.append(piece[..]);
            continue;
        }
        if buf.len > WS_MAX_FRAME_BYTES + 16384 {
            var close_f: u8[>..] = [];
            ws_encode_close(1009, close_f);
            let _ = ws_write_locked(sock, close_f[..]);
            return 0;
        }
        let n = net::read(sock, buf, 8192);
        if n <= 0 { return 0; }
    }
    return 0;
}

fn ws_recv_frame(sock: i64, buf: u8[>..]&, payload_out: u8[>..]&) -> u8 {
    return ws_recv_frame_ex(sock, buf, false, payload_out);
}

fn ws_recv_client_frame(sock: i64, buf: u8[>..]&, payload_out: u8[>..]&) -> u8 {
    return ws_recv_frame_ex(sock, buf, true, payload_out);
}

// ---------------------------------------------------------------------------
// Channel Presence Registry (Online Members with Heartbeat TTL Eviction)
// ---------------------------------------------------------------------------

struct PresenceMember {
    channel: u8[..127] = "",
    member_id: u8[..63] = "",
    meta_json: u8[..255] = "{}",
    last_seen_ms: i64 = 0,
}

root struct PresenceRegistry {
    members: PresenceMember[>..<] = [],
}

fn safe_meta_json(meta_json: const u8[:]) -> const u8[:] {
    let t = trim(meta_json);
    if t.len == 0 || t.len > 255 { return "{}"; }
    if !kboot_ddd::is_valid_json_value(t) { return "{}"; }
    return t;
}

fn presence_heartbeat(reg: PresenceRegistry&, channel: const u8[:], member_id: const u8[:],
                      meta_json: const u8[:], now_ms: i64) {
    let ch = kboot_ddd::clip(channel, 127);
    let mid = kboot_ddd::clip(member_id, 63);
    let meta = safe_meta_json(meta_json);
    rt_lock_acquire();
    defer rt_lock_release();
    for i in reg.members.len {
        if reg.members[i].channel[..] == ch && reg.members[i].member_id[..] == mid {
            reg.members[i].last_seen_ms = now_ms;
            if meta_json.len > 0 { reg.members[i].meta_json = meta; }
            return;
        }
    }
    if reg.members.len >= REALTIME_MAX_MEMBERS {
        // Evict stalest member to keep registry bounded
        var oldest_i: i64 = 0;
        for i in 1..reg.members.len {
            if reg.members[i].last_seen_ms < reg.members[oldest_i].last_seen_ms { oldest_i = i; }
        }
        reg.members[oldest_i] = PresenceMember {
            channel: ch,
            member_id: mid,
            meta_json: meta,
            last_seen_ms: now_ms,
        };
        return;
    }
    reg.members.push(PresenceMember {
        channel: ch,
        member_id: mid,
        meta_json: meta,
        last_seen_ms: now_ms,
    });
}

fn presence_leave(reg: PresenceRegistry&, channel: const u8[:], member_id: const u8[:]) -> bool {
    let ch = kboot_ddd::clip(channel, 127);
    let mid = kboot_ddd::clip(member_id, 63);
    rt_lock_acquire();
    defer rt_lock_release();
    for i in reg.members.len {
        if reg.members[i].channel[..] == ch && reg.members[i].member_id[..] == mid {
            let last = reg.members.len - 1;
            if i != last { reg.members[i] = reg.members[last]; }
            reg.members.resize(last);
            return true;
        }
    }
    return false;
}

fn presence_prune_expired(reg: PresenceRegistry&, ttl_ms: i64, now_ms: i64) -> i64 {
    rt_lock_acquire();
    defer rt_lock_release();
    var removed: i64 = 0;
    var i: i64 = 0;
    while i < reg.members.len {
        if now_ms - reg.members[i].last_seen_ms > ttl_ms {
            let last = reg.members.len - 1;
            if i != last { reg.members[i] = reg.members[last]; }
            reg.members.resize(last);
            removed += 1;
        } else {
            i += 1;
        }
    }
    return removed;
}

fn presence_list_json(reg: const PresenceRegistry&, channel: const u8[:], out: u8[>..]&) -> i64 {
    let ch = kboot_ddd::clip(channel, 127);
    rt_lock_acquire();
    defer rt_lock_release();
    out.push('[');
    var count: i64 = 0;
    for i in reg.members.len {
        if reg.members[i].channel[..] == ch {
            let m = reg.members[i];
            if count > 0 { out.push(','); }
            out.append("{\"id\":");
            json::format_string(out, m.member_id[..]);
            out.append(",\"last_seen_ms\":");
            json::format_int(out, m.last_seen_ms);
            out.append(",\"meta\":");
            out.append(if kboot_ddd::is_valid_json_value(m.meta_json[..]) { m.meta_json[..] } else { "{}" });
            out.push('}');
            count += 1;
        }
    }
    out.push(']');
    return count;
}

// Strict RFC 6455 WebSocket frame decoder.
// Returns bytes consumed (>0), 0 if incomplete, -1 if malformed / violates RFC 6455.
fn ws_decode_frame_ex(raw: const u8[:], max_frame_bytes: i64,
                      fin_out: bool&, masked_out: bool&,
                      opcode_out: u8&, payload_out: u8[>..]&) -> i64 {
    if raw.len < 2 { return 0; }
    // RSV1-RSV3 must be 0 when no extensions are negotiated (RFC 6455 §5.2)
    if (raw[0] & 0x70) != 0 { return -1; }
    let fin = (raw[0] & 0x80) != 0;
    let op = raw[0] & 0x0F;
    let valid_op = op == WS_OP_CONT || op == WS_OP_TEXT || op == WS_OP_BINARY ||
                   op == WS_OP_CLOSE || op == WS_OP_PING || op == WS_OP_PONG;
    if !valid_op { return -1; }
    let masked = (raw[1] & 0x80) != 0;
    var plen: i64 = raw[1] & 0x7F;
    var pos: i64 = 2;
    if plen == 126 {
        if raw.len < 4 { return 0; }
        plen = ((raw[2] as i64) << 8) | raw[3];
        if plen < 126 { return -1; } // RFC 6455 §5.2: minimal length encoding required
        pos = 4;
    } else if plen == 127 {
        if raw.len < 10 { return 0; }
        // RFC 6455 §5.2: most significant bit of 64-bit length MUST be 0
        if (raw[2] & 0x80) != 0 { return -1; }
        plen = 0;
        for i in 8 { plen = (plen << 8) | raw[2 + i]; }
        if plen < 65536 { return -1; } // RFC 6455 §5.2: minimal length encoding required
        pos = 10;
    }
    // RFC 6455 §5.5: control frames MUST NOT be fragmented and MUST have payload <= 125 bytes
    if op >= 8 && (!fin || plen > 125) { return -1; }
    let cap = if max_frame_bytes > 0 { max_frame_bytes } else { WS_MAX_FRAME_BYTES };
    if plen < 0 { return -1; }
    if plen > cap { return -2; }
    var mask: u8[4] = [0; 4];
    if masked {
        if raw.len - pos < 4 { return 0; }
        for i in 4 { mask[i] = raw[pos + i]; }
        pos += 4;
    }
    if plen > raw.len - pos { return 0; }
    fin_out = fin;
    masked_out = masked;
    opcode_out = op;
    for i in plen {
        let b = raw[pos + i];
        payload_out.push(if masked { b ^ mask[i & 3] } else { b });
    }
    return pos + plen;
}

// Decode one WebSocket frame (supports masked client frames & unmasked server frames).
// Returns bytes consumed (>0), 0 if incomplete, -1 if malformed.
fn ws_decode_frame(raw: const u8[:], opcode_out: u8&, payload_out: u8[>..]&) -> i64 {
    var fin = false;
    var masked = false;
    return ws_decode_frame_ex(raw, WS_MAX_FRAME_BYTES, fin, masked, opcode_out, payload_out);
}

// ---------------------------------------------------------------------------
// Pure-K Redis RESP2 Wire Codec & TCP Client
// ---------------------------------------------------------------------------

fn resp_append_bulk(out: u8[>..]&, s: const u8[:]) {
    format(out, "$", s.len, "\r\n");
    out.append(s);
    out.append("\r\n");
}

fn resp_cmd2(a: const u8[:], b: const u8[:], out: u8[>..]&) {
    out.append("*2\r\n");
    resp_append_bulk(out, a);
    resp_append_bulk(out, b);
}

fn resp_cmd3(a: const u8[:], b: const u8[:], c: const u8[:], out: u8[>..]&) {
    out.append("*3\r\n");
    resp_append_bulk(out, a);
    resp_append_bulk(out, b);
    resp_append_bulk(out, c);
}

fn resp_cmd_set_px(key: const u8[:], val: const u8[:], ttl_ms: i64, out: u8[>..]&) {
    var ms_s: u8[>..] = [];
    format(ms_s, ttl_ms);
    out.append("*5\r\n");
    resp_append_bulk(out, "SET");
    resp_append_bulk(out, key);
    resp_append_bulk(out, val);
    resp_append_bulk(out, "PX");
    resp_append_bulk(out, ms_s[..]);
}

// Parse one complete RESP2 frame (simple string +, error -, integer :, bulk $, array *).
// Returns 1=value written, 0=nil ($-1/*-1), -2=incomplete, -3=valid Redis -ERR reply, -1=malformed.
recursive fn resp_parse_frame_depth(raw: const u8[:], depth: i32, out: u8[>..]&, consumed_out: i64&) -> i32 {
    if depth > 4 { return -1; }
    if raw.len < 3 { return -2; }
    let tag = raw[0];
    let nl = find(raw, "\r\n");
    if nl < 0 {
        return if raw.len > 65536 { -1 } else { -2 };
    }
    if tag == '+' || tag == ':' {
        out.append(raw[1..nl]);
        consumed_out = nl + 2;
        return 1;
    }
    if tag == '-' {
        out.append(raw[1..nl]);
        consumed_out = nl + 2;
        return -3;
    }
    if tag == '$' {
        let n, ok = parse_int(raw[1..nl], 10);
        if !ok { return -1; }
        if n == -1 {
            consumed_out = nl + 2;
            return 0;
        }
        if n < -1 || n > RESP_MAX_BULK_BYTES { return -1; }
        let start = nl + 2;
        if raw.len - start < n + 2 { return -2; }
        if raw[start + n] != '\r' || raw[start + n + 1] != '\n' { return -1; }
        out.append(raw[start..start + n]);
        consumed_out = start + n + 2;
        return 1;
    }
    if tag == '*' {
        let count, ok = parse_int(raw[1..nl], 10);
        if !ok { return -1; }
        if count == -1 {
            consumed_out = nl + 2;
            return 0;
        }
        if count < -1 || count > 4096 { return -1; }
        var pos = nl + 2;
        let out_start = out.len;
        var saw_err = false;
        for i in count {
            if i > 0 { out.push('\n'); }
            var elem_cons: i64 = 0;
            let st = resp_parse_frame_depth(raw[pos..], depth + 1, out, elem_cons);
            if st == -3 {
                saw_err = true;
                pos += elem_cons;
                continue;
            }
            if st < 0 {
                out.resize(out_start);
                return st;
            }
            pos += elem_cons;
        }
        consumed_out = pos;
        return if saw_err { -3 } else { 1 };
    }
    return -1;
}

// Parse a RESP2 simple string (+), error (-), integer (:), bulk string ($), or array (*).
// Returns 1=value written, 0=nil ($-1/*-1), -1=error/malformed/incomplete.
fn resp_parse_reply(raw: const u8[:], out: u8[>..]&) -> i32 {
    var cons: i64 = 0;
    let st = resp_parse_frame_depth(raw, 0, out, cons);
    if st < 0 { return -1; }
    return st;
}

struct RedisClient {
    sock: i64 = -1,
    connected: bool = false,
    rx_buf: u8[16384] = [0; 16384],
    rx_len: i64 = 0,
}

fn redis_connect(host: const u8[:], port: i32, timeout_ms: i32) -> RedisClient {
    let sock = net::connect_tcp(host, port, timeout_ms);
    if sock <= 0 { return RedisClient { .. }; }
    let _ = net::set_timeout(sock, timeout_ms, timeout_ms);
    return RedisClient { sock: sock, connected: true, .. };
}

fn redis_close(rc: RedisClient&) {
    if rc.connected && rc.sock > 0 {
        net::close(rc.sock);
    }
    rc.sock = -1;
    rc.connected = false;
    rc.rx_len = 0;
}

fn redis_exec_raw(rc: const RedisClient&, wire: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    if !rc.connected || rc.sock <= 0 { return -1; }
    if !net::write_all(rc.sock, wire) { return -1; }
    var buf: u8[>..] = [];
    loop {
        var cons: i64 = 0;
        out.clear();
        let st = resp_parse_frame_depth(buf[..], 0, out, cons);
        if st == -3 { return -1; }
        if st != -2 { return st; }
        if buf.len > RESP_MAX_BULK_BYTES + 65536 {
            out.clear();
            return -1;
        }
        let n = net::read(rc.sock, buf, 65536);
        if n <= 0 {
            out.clear();
            return -1;
        }
    }
    return -1;
}

// Execute a RESP2 command preserving pipelined trailing bytes in `rc.rx_buf` and closing the socket
// if transport/framing desynchronizes (valid Redis `-ERR` replies keep the connection synchronized).
fn redis_exec(rc: RedisClient&, wire: const u8[:], out: u8[>..]&) -> i32 {
    out.clear();
    if !rc.connected || rc.sock <= 0 { return -1; }
    if !net::write_all(rc.sock, wire) {
        redis_close(rc);
        return -1;
    }
    var buf: u8[>..] = [];
    if rc.rx_len > 0 {
        buf.append(rc.rx_buf[..rc.rx_len]);
        rc.rx_len = 0;
    }
    loop {
        var cons: i64 = 0;
        out.clear();
        let st = resp_parse_frame_depth(buf[..], 0, out, cons);
        if st != -2 {
            if cons > 0 && cons < buf.len {
                let rem = buf.len - cons;
                if rem <= 16384 {
                    for i in rem { rc.rx_buf[i] = buf[cons + i]; }
                    rc.rx_len = rem;
                } else {
                    redis_close(rc);
                }
            }
            if st == -3 { return -1; } // Valid Redis -ERR reply; stream stays synchronized!
            if st < 0 { redis_close(rc); }
            return st;
        }
        if buf.len > RESP_MAX_BULK_BYTES + 65536 {
            out.clear();
            redis_close(rc);
            return -1;
        }
        let n = net::read(rc.sock, buf, 65536);
        if n <= 0 {
            out.clear();
            redis_close(rc);
            return -1;
        }
    }
    return -1;
}

fn redis_publish(rc: RedisClient&, channel: const u8[:], payload: const u8[:]) -> bool {
    var cmd: u8[>..] = [];
    resp_cmd3("PUBLISH", channel, payload, cmd);
    var reply: u8[>..] = [];
    return redis_exec(rc, cmd[..], reply) >= 0;
}

fn redis_publish_checked(rc: RedisClient&, channel: const u8[:], payload: const u8[:]) -> bool {
    return redis_publish(rc, channel, payload);
}

// ---------------------------------------------------------------------------
// WakeHub — Fixed-Capacity Circular Ring Buffer + O(1) Cursor Jump + Coalesced SSE
// ---------------------------------------------------------------------------

struct WakeEvent {
    seq: i64 = 0,
    channel: u8[..127] = "",
    event_name: u8[..63] = "message",
    created_at_ms: i64 = 0,
    data: u8[..511] = "",
}

root struct WakeHub {
    next_seq: i64 = 1,
    max_history: i64 = 512,
    events: WakeEvent[>..<] = [],
}

fn hub_publish_at(hub: WakeHub&, channel: const u8[:], event_name: const u8[:], data_json: const u8[:], now_ms: i64) -> i64 {
    var clean_ev: u8[>..] = [];
    append_sse_sanitized(clean_ev, event_name);
    let trimmed_data = trim(data_json);
    let safe_data = if trimmed_data.len > 511 && (trimmed_data[0] == '{' || trimmed_data[0] == '[') {
        "{}"
    } else {
        kboot_ddd::clip(trimmed_data, 511)
    };
    rt_lock_acquire();
    defer rt_lock_release();
    let cap = if hub.max_history > 0 { hub.max_history } else { 512 };
    let seq = hub.next_seq;
    hub.next_seq += 1;
    let slot = if (cap & (cap - 1)) == 0 { (seq - 1) & (cap - 1) } else { (seq - 1) % cap };
    if hub.events.len >= cap {
        // Steady-state in-place write avoids zero-initializing & copying a 720-byte temporary WakeEvent
        hub.events[slot].seq = seq;
        hub.events[slot].channel = kboot_ddd::clip(channel, 127);
        hub.events[slot].event_name = kboot_ddd::clip(clean_ev[..], 63);
        hub.events[slot].created_at_ms = now_ms;
        hub.events[slot].data = safe_data;
    } else {
        hub.events.push(WakeEvent {
            seq: seq,
            channel: kboot_ddd::clip(channel, 127),
            event_name: kboot_ddd::clip(clean_ev[..], 63),
            created_at_ms: now_ms,
            data: safe_data,
        });
    }
    return seq;
}

fn hub_publish(hub: WakeHub&, channel: const u8[:], event_name: const u8[:], data_json: const u8[:]) -> i64 {
    return hub_publish_at(hub, channel, event_name, data_json, kboot_ddd::now_ms());
}

fn hub_publish_agent_wake(hub: WakeHub&, workspace_id: const u8[:], kind: const u8[:]) -> i64 {
    var ch: u8[>..] = [];
    format(ch, "ws:", workspace_id, ":agent-wake");
    var body: u8[>..] = [];
    body.append("{\"kinds\":[");
    json::format_string(body, kind);
    body.append("]}");
    return hub_publish(hub, ch[..], "wake", body[..]);
}

fn hub_publish_ui_wake(hub: WakeHub&, workspace_id: const u8[:], topic: const u8[:]) -> i64 {
    var ch: u8[>..] = [];
    format(ch, "ws:", workspace_id, ":ui-wake");
    var body: u8[>..] = [];
    body.append("{\"topics\":[");
    json::format_string(body, topic);
    body.append("]}");
    return hub_publish(hub, ch[..], "wake", body[..]);
}

// Flush any events for `channel` strictly after `cursor_seq` over an open SSE socket.
// Uses O(1) ring jump + single coalesced write syscall. Advances `cursor_seq` on success.
fn hub_flush_sse(hub: const WakeHub&, channel: const u8[:], cursor_seq: i64&, sock: i64) -> i64 {
    let ch = kboot_ddd::clip(channel, 127);
    var batch: u8[>..] = [];
    var sent: i64 = 0;
    var last_seq = cursor_seq;
    var head_seq: i64 = 0;

    rt_lock_acquire();
    if hub.events.len == 0 || cursor_seq >= hub.next_seq - 1 {
        rt_lock_release();
        return 0;
    }
    let cap = if hub.max_history > 0 { hub.max_history } else { 512 };
    let oldest = if hub.next_seq - 1 > cap { hub.next_seq - cap } else { 1 };
    let start_seq = if cursor_seq + 1 > oldest { cursor_seq + 1 } else { oldest };
    head_seq = hub.next_seq - 1;

    var s = start_seq;
    while s < hub.next_seq {
        let slot = (s - 1) % cap;
        if slot < hub.events.len && hub.events[slot].seq == s && hub.events[slot].channel[..] == ch {
            let e = hub.events[slot];
            format(batch, "id: ", e.seq, "\n");
            if e.event_name.len > 0 {
                batch.append("event: ");
                append_sse_sanitized(batch, e.event_name[..]);
                batch.push('\n');
            }
            let data = e.data[..];
            var pos: i64 = 0;
            loop {
                var end = pos;
                while end < data.len && data[end] != '\n' && data[end] != '\r' { end += 1; }
                format(batch, "data: ", data[pos..end], "\n");
                if end >= data.len { break; }
                if data[end] == '\r' && end + 1 < data.len && data[end + 1] == '\n' {
                    pos = end + 2;
                } else {
                    pos = end + 1;
                }
            }
            batch.push('\n');
            last_seq = s;
            sent += 1;
        }
        s += 1;
    }
    rt_lock_release();

    if sent == 0 {
        cursor_seq = head_seq;
        return 0;
    }
    if !net::write_all(sock, batch[..]) {
        return -1;
    }
    cursor_seq = head_seq;
    let _ = last_seq;
    return sent;
}

// ---------------------------------------------------------------------------
// Live RFC 6455 WebSocket Room Broadcast Hub (`WsHub`)
// ---------------------------------------------------------------------------

struct WsSubscriber {
    room: u8[..127] = "",
    client_id: u8[..63] = "",
    sock: i64 = -1,
    conn_gen: i64 = 0,
}

root struct WsHub {
    next_gen: i64 = 1,
    subs: WsSubscriber[>..<] = [],
}

// 64 cache-line-spaced per-socket TX stripe locks (eliminates single slow client process-wide WS DoS).
var g_ws_tx_lock_buf: u8[4160] = [0; 4160];

fn ws_tx_lock_ptr(sock: i64) -> u64 {
    let base = (ffi::slice_ptr(g_ws_tx_lock_buf[..]) + 63) & 0xFFFFFFFFFFFFFFC0;
    let stripe = ((if sock >= 0 { sock } else { -sock }) & 63) as u64;
    return base + stripe * 64;
}

fn ws_tx_lock_acquire(sock: i64) {
    let p = ws_tx_lock_ptr(sock);
    var spins: i32 = 0;
    while !ffi::atomic_cas_i64(p, 0, 1) {
        spins += 1;
        if spins > 64 {
            sleep_ms(0);
            spins = 0;
        }
    }
}

fn ws_tx_lock_release(sock: i64) {
    ffi::atomic_store_i64(ws_tx_lock_ptr(sock), 0);
}

// Subscribe a WebSocket connection to a room and return its monotonic `conn_gen` fencing token.
fn ws_hub_subscribe_gen(hub: WsHub&, room: const u8[:], client_id: const u8[:], sock: i64) -> i64 {
    if sock <= 0 { return 0; }
    let r = kboot_ddd::clip(room, 127);
    let cid = kboot_ddd::clip(client_id, 63);
    rt_lock_acquire();
    defer rt_lock_release();
    let gen = hub.next_gen;
    hub.next_gen += 1;
    for i in hub.subs.len {
        if hub.subs[i].sock == sock && hub.subs[i].room[..] == r {
            hub.subs[i].client_id = cid;
            hub.subs[i].conn_gen = gen;
            return gen;
        }
    }
    if hub.subs.len >= REALTIME_MAX_MEMBERS { return 0; }
    hub.subs.push(WsSubscriber { room: r, client_id: cid, sock: sock, conn_gen: gen });
    return gen;
}

fn ws_hub_subscribe(hub: WsHub&, room: const u8[:], client_id: const u8[:], sock: i64) {
    let _ = ws_hub_subscribe_gen(hub, room, client_id, sock);
}

fn ws_hub_unsubscribe(hub: WsHub&, sock: i64) -> i64 {
    // Acquire per-socket TX stripe lock before rt_lock so no in-flight broadcast writes to `sock` after unsubscribe
    ws_tx_lock_acquire(sock);
    defer ws_tx_lock_release(sock);
    rt_lock_acquire();
    defer rt_lock_release();
    var removed: i64 = 0;
    var i: i64 = 0;
    while i < hub.subs.len {
        if hub.subs[i].sock == sock {
            swap_remove(hub.subs, i);
            removed += 1;
        } else {
            i += 1;
        }
    }
    return removed;
}

// Atomically unsubscribe and close a WebSocket client ONLY if it still owns `conn_gen` (if > 0)
// and had >= 1 active subscription, preventing FD-reuse double-close and cross-tenant kills.
// Formally verified by `specs/tla/WsHubLifecycle.tla`.
fn ws_hub_close_client_fenced(hub: WsHub&, sock: i64, conn_gen: i64) -> bool {
    if sock <= 0 { return false; }
    ws_tx_lock_acquire(sock);
    rt_lock_acquire();
    var removed: i64 = 0;
    var i: i64 = 0;
    while i < hub.subs.len {
        if hub.subs[i].sock == sock && (conn_gen <= 0 || hub.subs[i].conn_gen == conn_gen) {
            swap_remove(hub.subs, i);
            removed += 1;
        } else {
            i += 1;
        }
    }
    rt_lock_release();
    if removed > 0 {
        net::close(sock);
    }
    ws_tx_lock_release(sock);
    return removed > 0;
}

// Atomically unsubscribe and close a WebSocket client socket under its TX stripe lock (only closes if still subscribed).
fn ws_hub_close_client(hub: WsHub&, sock: i64) {
    let _ = ws_hub_close_client_fenced(hub, sock, 0);
}

fn ws_hub_room_count(hub: const WsHub&, room: const u8[:]) -> i64 {
    let r = kboot_ddd::clip(room, 127);
    rt_lock_acquire();
    defer rt_lock_release();
    var n: i64 = 0;
    for i in hub.subs.len {
        if hub.subs[i].room[..] == r { n += 1; }
    }
    return n;
}

// Broadcast a text frame to every subscriber in `room`. Snapshots (sock, conn_gen) under rt_lock,
// locks ONLY each target socket's TX stripe during write (never blocks unrelated sockets), and prunes matching (sock, conn_gen).
fn ws_hub_broadcast_text(hub: WsHub&, room: const u8[:], payload: const u8[:]) -> i64 {
    let r = kboot_ddd::clip(room, 127);
    var frame: u8[>..] = [];
    ws_encode_frame(WS_OP_TEXT, payload, frame);

    var target_socks: i64[>..] = [];
    var target_gens: i64[>..] = [];
    rt_lock_acquire();
    for i in hub.subs.len {
        if hub.subs[i].room[..] == r && hub.subs[i].sock > 0 {
            target_socks.push(hub.subs[i].sock);
            target_gens.push(hub.subs[i].conn_gen);
        }
    }
    rt_lock_release();

    var sent: i64 = 0;
    var failed_socks: i64[>..] = [];
    var failed_gens: i64[>..] = [];
    for ti in target_socks.len {
        let s = target_socks[ti];
        let g = target_gens[ti];
        ws_tx_lock_acquire(s);
        var still_live = false;
        rt_lock_acquire();
        for i in hub.subs.len {
            if hub.subs[i].room[..] == r && hub.subs[i].sock == s && hub.subs[i].conn_gen == g {
                still_live = true;
                break;
            }
        }
        rt_lock_release();
        if !still_live {
            ws_tx_lock_release(s);
            continue;
        }
        let ok = net::write_all(s, frame[..]);
        ws_tx_lock_release(s);
        if ok {
            sent += 1;
        } else {
            failed_socks.push(s);
            failed_gens.push(g);
        }
    }
    if failed_socks.len > 0 {
        rt_lock_acquire();
        for fi in failed_socks.len {
            let dead_s = failed_socks[fi];
            let dead_g = failed_gens[fi];
            var i: i64 = 0;
            while i < hub.subs.len {
                if hub.subs[i].room[..] == r && hub.subs[i].sock == dead_s && hub.subs[i].conn_gen == dead_g {
                    swap_remove(hub.subs, i);
                } else {
                    i += 1;
                }
            }
        }
        rt_lock_release();
    }
    return sent;
}

// ---------------------------------------------------------------------------
// Fluent UFCS Chaining API (`PresenceRegistry&`, `WsHub&`)
// ---------------------------------------------------------------------------

fn heartbeat(reg: PresenceRegistry&, room: const u8[:], member_id: const u8[:],
             meta_json: const u8[:], now_ms: i64) -> PresenceRegistry& {
    presence_heartbeat(reg, room, member_id, meta_json, now_ms);
    return reg;
}

fn leave(reg: PresenceRegistry&, room: const u8[:], member_id: const u8[:]) -> bool {
    return presence_leave(reg, room, member_id);
}

fn prune(reg: PresenceRegistry&, ttl_ms: i64, now_ms: i64) -> i64 {
    return presence_prune_expired(reg, ttl_ms, now_ms);
}

fn list_json(reg: const PresenceRegistry&, room: const u8[:], out: u8[>..]&) -> i64 {
    return presence_list_json(reg, room, out);
}

fn subscribe(hub: WsHub&, room: const u8[:], client_id: const u8[:], sock: i64) -> WsHub& {
    ws_hub_subscribe(hub, room, client_id, sock);
    return hub;
}

fn subscribe_gen(hub: WsHub&, room: const u8[:], client_id: const u8[:], sock: i64) -> i64 {
    return ws_hub_subscribe_gen(hub, room, client_id, sock);
}

fn unsubscribe(hub: WsHub&, sock: i64) -> i64 {
    return ws_hub_unsubscribe(hub, sock);
}

fn close_client(hub: WsHub&, sock: i64) -> WsHub& {
    ws_hub_close_client(hub, sock);
    return hub;
}

fn close_client_fenced(hub: WsHub&, sock: i64, conn_gen: i64) -> bool {
    return ws_hub_close_client_fenced(hub, sock, conn_gen);
}

fn room_count(hub: const WsHub&, room: const u8[:]) -> i64 {
    return ws_hub_room_count(hub, room);
}

fn broadcast_text(hub: WsHub&, room: const u8[:], payload: const u8[:]) -> i64 {
    return ws_hub_broadcast_text(hub, room, payload);
}

// ---------------------------------------------------------------------------
// Kense OS Tenant-Scoped WebSocket Room Isolation & Instant Actor Revocation
// ---------------------------------------------------------------------------

// Build a canonical tenant-isolated room key (`t:<org>:<project>:<channel>`) preventing cross-org collisions.
fn ws_tenant_room_key(org_id: const u8[:], project_id: const u8[:], channel: const u8[:], out: u8[>..]&) -> bool {
    if !kboot_ddd::tenant_id_valid(org_id) || !kboot_ddd::tenant_id_valid(project_id) || channel.len == 0 {
        return false;
    }
    out.append("t:");
    out.append(org_id);
    out.push(':');
    out.append(project_id);
    out.push(':');
    out.append(channel);
    return true;
}

// Immediately revoke and fenced-close every live WebSocket subscription held by `actor_id`
// inside `(org_id, project_id)` (fulfills STK-20 & M1 instant member revocation).
fn ws_hub_revoke_tenant_actor(hub: WsHub&, org_id: const u8[:], project_id: const u8[:],
                              actor_id: const u8[:]) -> i64 {
    if !kboot_ddd::tenant_id_valid(org_id) || !kboot_ddd::tenant_id_valid(project_id) || actor_id.len == 0 {
        return 0;
    }
    var prefix: u8[>..] = [];
    prefix.append("t:");
    prefix.append(org_id);
    prefix.push(':');
    prefix.append(project_id);
    prefix.push(':');

    var target_socks: i64[>..<] = [];
    var target_gens: i64[>..<] = [];
    rt_lock_acquire();
    for i in hub.subs.len {
        if starts_with(hub.subs[i].room[..], prefix[..]) && hub.subs[i].client_id[..] == actor_id {
            target_socks.push(hub.subs[i].sock);
            target_gens.push(hub.subs[i].conn_gen);
        }
    }
    rt_lock_release();

    var closed: i64 = 0;
    for i in target_socks.len {
        if ws_hub_close_client_fenced(hub, target_socks[i], target_gens[i]) {
            closed += 1;
        }
    }
    return closed;
}

// ---------------------------------------------------------------------------
// Kense OS Multi-Level L1 (In-Memory) + L2 (Redis RESP2) LayeredCache
// with Epoch-Fenced Revocation Invalidation (verified by LayeredCacheInvalidation.tla)
// ---------------------------------------------------------------------------

const CACHE_MISS: i32 = 0;
const CACHE_HIT_L1: i32 = 1;
const CACHE_HIT_L2: i32 = 2;

struct L1CacheEntry {
    key: u8[..127] = "",
    val: u8[..511] = "",
    epoch: i64 = 0,
    expires_at_ms: i64 = 0,
    occupied: bool = false,
}

struct LayeredCache {
    entries: L1CacheEntry[64] = [L1CacheEntry { .. }; 64],
    cache_epoch: i64 = 1,
    l1_hits: i64 = 0,
    l2_hits: i64 = 0,
    misses: i64 = 0,
    invalidations: i64 = 0,
}

fn l1_slot_index(key: const u8[:]) -> i64 {
    return (hash(key) & 63) as i64;
}

fn layered_cache_put_l1(cache: LayeredCache&, key: const u8[:], val: const u8[:], ttl_ms: i64, now_ms: i64) {
    if key.len == 0 || key.len > 127 || val.len > 511 || ttl_ms <= 0 { return; }
    let idx = l1_slot_index(key);
    cache.entries[idx] = L1CacheEntry {
        key: kboot_ddd::clip(key, 127),
        val: kboot_ddd::clip(val, 511),
        epoch: cache.cache_epoch,
        expires_at_ms: now_ms + ttl_ms,
        occupied: true,
    };
}

// Write to L2 Redis (if connected) and populate L1 tagged with the current `cache_epoch`.
fn layered_cache_put(cache: LayeredCache&, rc: RedisClient&, key: const u8[:],
                     val: const u8[:], ttl_sec: i64, now_ms: i64) -> bool {
    if key.len == 0 || key.len > 127 || val.len > 511 || ttl_sec <= 0 { return false; }
    if rc.connected {
        var cmd: u8[>..] = [];
        resp_cmd_set_px(key, val, ttl_sec * 1000, cmd);
        var rep: u8[>..] = [];
        if redis_exec(rc, cmd[..], rep) < 0 { return false; }
    }
    layered_cache_put_l1(cache, key, val, ttl_sec * 1000, now_ms);
    return true;
}

// Read from L1 (only if epoch == cache_epoch and unexpired), falling back to L2 Redis and backfilling L1.
fn layered_cache_get(cache: LayeredCache&, rc: RedisClient&, key: const u8[:],
                     ttl_ms_on_fill: i64, now_ms: i64, out: u8[>..]&) -> i32 {
    if key.len == 0 || key.len > 127 { return CACHE_MISS; }
    let idx = l1_slot_index(key);
    if cache.entries[idx].occupied &&
       cache.entries[idx].key[..] == key &&
       cache.entries[idx].epoch == cache.cache_epoch &&
       cache.entries[idx].expires_at_ms > now_ms {
        out.clear();
        out.append(cache.entries[idx].val[..]);
        cache.l1_hits += 1;
        return CACHE_HIT_L1;
    }
    // Evict stale/expired L1 slot
    if cache.entries[idx].occupied && cache.entries[idx].key[..] == key {
        cache.entries[idx].occupied = false;
    }
    if rc.connected {
        var cmd: u8[>..] = [];
        resp_cmd2("GET", key, cmd);
        var rep: u8[>..] = [];
        let st = redis_exec(rc, cmd[..], rep);
        if st == 1 && rep.len > 0 {
            out.clear();
            out.append(rep[..]);
            if ttl_ms_on_fill > 0 {
                layered_cache_put_l1(cache, key, rep[..], ttl_ms_on_fill, now_ms);
            }
            cache.l2_hits += 1;
            return CACHE_HIT_L2;
        }
    }
    cache.misses += 1;
    return CACHE_MISS;
}

// Invalidate a specific key across L1 + L2 Redis and optionally broadcast invalidation over Redis Pub/Sub.
fn layered_cache_invalidate(cache: LayeredCache&, rc: RedisClient&, key: const u8[:],
                            pub_channel: const u8[:] = "") -> bool {
    if key.len == 0 || key.len > 127 { return false; }
    let idx = l1_slot_index(key);
    if cache.entries[idx].occupied && cache.entries[idx].key[..] == key {
        cache.entries[idx].occupied = false;
    }
    cache.invalidations += 1;
    if rc.connected {
        var cmd: u8[>..] = [];
        resp_cmd2("DEL", key, cmd);
        var rep: u8[>..] = [];
        let ok = redis_exec(rc, cmd[..], rep) >= 0;
        if ok && pub_channel.len > 0 {
            let _ = redis_publish(rc, pub_channel, key);
        }
        return ok;
    }
    return true;
}

// O(1) epoch bump instantly invalidates all stale L1 entries across the process (e.g. on KPolicy revocation).
fn layered_cache_bump_epoch(cache: LayeredCache&) -> i64 {
    cache.cache_epoch += 1;
    cache.invalidations += 1;
    return cache.cache_epoch;
}

// SingleFlight cache-aside loader: coalesces concurrent cache misses under lock so `Loader` executes
// at most once per miss burst, populating L2 Redis and L1 cleanly without thundering-herd DB storms.
fn layered_cache_get_or_load<Loader>(cache: LayeredCache&, rc: RedisClient&, key: const u8[:],
                                     ttl_sec: i64, now_ms: i64, out: u8[>..]&, hit_kind_out: i32&) -> bool {
    rt_lock_acquire();
    defer rt_lock_release();
    let hk = layered_cache_get(cache, rc, key, ttl_sec * 1000, now_ms, out);
    if hk != CACHE_MISS {
        hit_kind_out = hk;
        return true;
    }
    out.clear();
    if !Loader(out) {
        hit_kind_out = CACHE_MISS;
        return false;
    }
    let _ = layered_cache_put(cache, rc, key, out[..], ttl_sec, now_ms);
    hit_kind_out = CACHE_MISS;
    return true;
}

// ---------------------------------------------------------------------------
// P3: Bidirectional WebSocket Tunnel Proxy (KStack PTY Terminal & KChat)
// Supports instant atomic kill-switch (`stop_flag_ptr != 0`) on policy revocation.
// ---------------------------------------------------------------------------

// Relay one WebSocket frame from `src_sock` to `dst_sock`, re-encoding with `mask_out` as required by RFC 6455.
// Returns 1=relayed, 0=clean close/EOF/stopped, -1=protocol/IO error.
fn ws_tunnel_relay_frame(src_sock: i64, src_buf: u8[>..]&, dst_sock: i64,
                         expect_masked: bool, mask_out: bool,
                         stop_flag_ptr: u64, bytes_out: i64&) -> i32 {
    if stop_flag_ptr != 0 && ffi::atomic_load_i64(stop_flag_ptr) != 0 { return 0; }
    var pay: u8[>..] = [];
    let op = ws_recv_frame_ex(src_sock, src_buf, expect_masked, pay);
    if stop_flag_ptr != 0 && ffi::atomic_load_i64(stop_flag_ptr) != 0 { return 0; }
    if op == 0 || op == WS_OP_CLOSE { return 0; }
    var wire: u8[>..] = [];
    if mask_out {
        var mk: u8[4] = [0x37, 0xfa, 0x21, 0x3d];
        let _ = random_bytes(mk[..]);
        wire.push(0x80 | op);
        if pay.len <= 125 {
            wire.push((0x80 | (pay.len as! u8)));
        } else if pay.len <= 65535 {
            wire.push(0x80 | 126);
            wire.push(((pay.len >> 8) & 0xff) as! u8);
            wire.push((pay.len & 0xff) as! u8);
        } else {
            return -1;
        }
        wire.append(mk[..]);
        for i in pay.len { wire.push(pay[i] ^ mk[i & 3]); }
    } else {
        ws_encode_frame(op, pay[..], wire);
    }
    if !net::write_all(dst_sock, wire[..]) { return -1; }
    bytes_out += pay.len;
    return 1;
}

// ---------------------------------------------------------------------------
// Idiomatic K `using` / `dispose()` & Async-First Redis / LayeredCache / WS
// ---------------------------------------------------------------------------

// Enable `using var rc = redis_connect(...);` and `using var rc = await redis_connect_async(...);`
fn dispose(rc: RedisClient&) {
    redis_close(rc);
}

// Disposable bidirectional WebSocket tunnel guard (`using var tun = ws_tunnel_guard_open(...);`).
// Sets atomic stop flag, closes both sockets, and frees heap flag on exit or async cancellation.
struct WsTunnelGuard {
    client_fd: i64 = -1,
    upstream_fd: i64 = -1,
    stop_ptr: u64 = 0,
}

fn ws_tunnel_guard_open(client_fd: i64, upstream_fd: i64) -> WsTunnelGuard {
    let sp = ffi::alloc(8);
    if sp != 0 { ffi::atomic_store_i64(sp, 0); }
    return WsTunnelGuard { client_fd: client_fd, upstream_fd: upstream_fd, stop_ptr: sp };
}

fn ws_tunnel_guard_revoke(g: const WsTunnelGuard&) {
    if g.stop_ptr != 0 { ffi::atomic_store_i64(g.stop_ptr, 1); }
}

fn dispose(g: WsTunnelGuard&) {
    if g.stop_ptr != 0 {
        ffi::atomic_store_i64(g.stop_ptr, 1);
        ffi::free(g.stop_ptr);
        g.stop_ptr = 0;
    }
    if g.client_fd > 0 { net::close(g.client_fd); g.client_fd = -1; }
    if g.upstream_fd > 0 { net::close(g.upstream_fd); g.upstream_fd = -1; }
}

// Compact (<4KB poll frame) disposable async Redis client (`using var rc = await redis_connect_async(...);`).
struct AsyncRedisClient {
    sock: i64 = -1,
    connected: bool = false,
    rx_buf: u8[2048] = [0; 2048],
    rx_len: i64 = 0,
}

fn async_redis_close(rc: AsyncRedisClient&) {
    if rc.connected && rc.sock > 0 { net::close(rc.sock); }
    rc.sock = -1;
    rc.connected = false;
    rc.rx_len = 0;
}

fn dispose(rc: AsyncRedisClient&) {
    async_redis_close(rc);
}

// Cancellable non-blocking Redis RESP2 TCP connect & command execution.
async fn redis_connect_async(host: const u8[:], port: i32, timeout_ms: i32) -> AsyncRedisClient {
    let sock = await net::connect_tcp_async(host, port, timeout_ms);
    if sock <= 0 { return AsyncRedisClient { .. }; }
    return AsyncRedisClient { sock: sock, connected: true, .. };
}

async fn redis_exec_async(rc: AsyncRedisClient&, wire: const u8[:], out: u8[>..]&, timeout_ms: i32 = 3000) -> i32 {
    if !rc.connected || rc.sock <= 0 { out.clear(); return -1; }
    let w = await net::write_async(rc.sock, wire, timeout_ms);
    if w != wire.len {
        out.clear();
        async_redis_close(rc);
        return -1;
    }
    out.clear();
    var buf: u8[>..] = [];
    if rc.rx_len > 0 {
        buf.append(rc.rx_buf[..rc.rx_len]);
        rc.rx_len = 0;
    }
    loop {
        var cons: i64 = 0;
        out.clear();
        let st = resp_parse_frame_depth(buf[..], 0, out, cons);
        if st != -2 {
            if cons > 0 && cons < buf.len {
                let rem = buf.len - cons;
                if rem <= 2048 {
                    for i in rem { rc.rx_buf[i] = buf[cons + i]; }
                    rc.rx_len = rem;
                } else {
                    async_redis_close(rc);
                }
            }
            if st == -3 { return -1; }
            if st < 0 { async_redis_close(rc); }
            return st;
        }
        if buf.len > RESP_MAX_BULK_BYTES + 65536 {
            out.clear();
            async_redis_close(rc);
            return -1;
        }
        let n = await net::read_async(rc.sock, buf, 65536, timeout_ms);
        if n <= 0 {
            out.clear();
            async_redis_close(rc);
            return -1;
        }
    }
    return -1;
}

async fn redis_publish_async(rc: AsyncRedisClient&, channel: const u8[:], payload: const u8[:], timeout_ms: i32 = 3000) -> bool {
    var cmd: u8[>..] = [];
    resp_cmd3("PUBLISH", channel, payload, cmd);
    var rep: u8[>..] = [];
    return (await redis_exec_async(rc, cmd[..], rep, timeout_ms)) >= 0;
}

// Fixed-layout (`AK_FIXED`) L1+L2 AsyncLayeredCache — 100% borrowable across `await` points!
struct AsyncL1Entry {
    key: u8[128] = [0; 128],
    key_len: i32 = 0,
    val: u8[512] = [0; 512],
    val_len: i32 = 0,
    epoch: i64 = 0,
    expires_at_ms: i64 = 0,
    occupied: bool = false,
}

struct AsyncLayeredCache {
    entries: AsyncL1Entry[64] = [AsyncL1Entry { .. }; 64],
    cache_epoch: i64 = 1,
    l1_hits: i64 = 0,
    l2_hits: i64 = 0,
    misses: i64 = 0,
    invalidations: i64 = 0,
}

fn async_l1_put(cache: AsyncLayeredCache&, key: const u8[:], val: const u8[:], ttl_ms: i64, now_ms: i64) {
    if key.len == 0 || key.len > 128 || val.len > 512 || ttl_ms <= 0 { return; }
    let idx = l1_slot_index(key);
    for i in key.len { cache.entries[idx].key[i] = key[i]; }
    cache.entries[idx].key_len = key.len as! i32;
    for i in val.len { cache.entries[idx].val[i] = val[i]; }
    cache.entries[idx].val_len = val.len as! i32;
    cache.entries[idx].epoch = cache.cache_epoch;
    cache.entries[idx].expires_at_ms = now_ms + ttl_ms;
    cache.entries[idx].occupied = true;
}

// Async L1+L2 LayeredCache operations (non-blocking Redis L2 + epoch-fenced fixed-layout L1).
async fn layered_cache_put_async(cache: AsyncLayeredCache&, rc: AsyncRedisClient&, key: const u8[:],
                                 val: const u8[:], ttl_sec: i64, now_ms: i64) -> bool {
    if key.len == 0 || key.len > 128 || val.len > 512 || ttl_sec <= 0 { return false; }
    if rc.connected {
        var cmd: u8[>..] = [];
        resp_cmd_set_px(key, val, ttl_sec * 1000, cmd);
        var rep: u8[>..] = [];
        if (await redis_exec_async(rc, cmd[..], rep, 3000)) < 0 { return false; }
    }
    async_l1_put(cache, key, val, ttl_sec * 1000, now_ms);
    return true;
}

async fn layered_cache_get_async(cache: AsyncLayeredCache&, rc: AsyncRedisClient&, key: const u8[:],
                                 ttl_ms_on_fill: i64, now_ms: i64, out: u8[>..]&) -> i32 {
    if key.len == 0 || key.len > 128 { return CACHE_MISS; }
    let idx = l1_slot_index(key);
    if cache.entries[idx].occupied &&
       cache.entries[idx].key[..cache.entries[idx].key_len] == key &&
       cache.entries[idx].epoch == cache.cache_epoch &&
       cache.entries[idx].expires_at_ms > now_ms {
        out.clear();
        out.append(cache.entries[idx].val[..cache.entries[idx].val_len]);
        cache.l1_hits += 1;
        return CACHE_HIT_L1;
    }
    if cache.entries[idx].occupied && cache.entries[idx].key[..cache.entries[idx].key_len] == key {
        cache.entries[idx].occupied = false;
    }
    if rc.connected {
        var cmd: u8[>..] = [];
        resp_cmd2("GET", key, cmd);
        var rep: u8[>..] = [];
        let st = await redis_exec_async(rc, cmd[..], rep, 3000);
        if st == 1 && rep.len > 0 {
            if ttl_ms_on_fill > 0 {
                async_l1_put(cache, key, rep[..], ttl_ms_on_fill, now_ms);
            }
            out.clear();
            out.append(rep[..]);
            cache.l2_hits += 1;
            return CACHE_HIT_L2;
        }
    }
    cache.misses += 1;
    return CACHE_MISS;
}

async fn layered_cache_invalidate_async(cache: AsyncLayeredCache&, rc: AsyncRedisClient&, key: const u8[:],
                                        pub_channel: const u8[:] = "") -> bool {
    if key.len == 0 || key.len > 128 { return false; }
    let idx = l1_slot_index(key);
    if cache.entries[idx].occupied && cache.entries[idx].key[..cache.entries[idx].key_len] == key {
        cache.entries[idx].occupied = false;
    }
    cache.invalidations += 1;
    if rc.connected {
        var cmd: u8[>..] = [];
        resp_cmd2("DEL", key, cmd);
        var rep: u8[>..] = [];
        let ok = (await redis_exec_async(rc, cmd[..], rep, 3000)) >= 0;
        if ok && pub_channel.len > 0 {
            let _ = await redis_publish_async(rc, pub_channel, key, 3000);
        }
        return ok;
    }
    return true;
}

// Non-blocking cancellable WebSocket frame receiver & tunnel relay.
async fn ws_recv_frame_async(sock: i64, buf: u8[>..]&, expect_masked: bool,
                             payload_out: u8[>..]&, timeout_ms: i32 = 5000) -> u8 {
    payload_out.clear();
    loop {
        var fin = false;
        var masked = false;
        var op: u8 = 0;
        payload_out.clear();
        let cons = ws_decode_frame_ex(buf[..], WS_MAX_FRAME_BYTES, fin, masked, op, payload_out);
        if cons < 0 { return 0; }
        if cons > 0 {
            var rem: u8[>..] = [];
            if cons < buf.len { rem.append(buf[cons..]); }
            buf.clear(); buf.append(rem[..]);
            if expect_masked && !masked { payload_out.clear(); return 0; }
            return op;
        }
        if buf.len > WS_MAX_FRAME_BYTES + 16 { return 0; }
        let n = await net::read_async(sock, buf, 8192, timeout_ms);
        if n <= 0 { return 0; }
    }
    return 0;
}

async fn ws_tunnel_relay_frame_async(src_sock: i64, src_buf: u8[>..]&, dst_sock: i64,
                                     expect_masked: bool, mask_out: bool,
                                     stop_flag_ptr: u64, bytes_out: i64&, timeout_ms: i32 = 5000) -> i32 {
    if stop_flag_ptr != 0 && ffi::atomic_load_i64(stop_flag_ptr) != 0 { return 0; }
    var pay: u8[>..] = [];
    let op = await ws_recv_frame_async(src_sock, src_buf, expect_masked, pay, timeout_ms);
    if stop_flag_ptr != 0 && ffi::atomic_load_i64(stop_flag_ptr) != 0 { return 0; }
    if op == 0 || op == WS_OP_CLOSE { return 0; }
    var wire: u8[>..] = [];
    if mask_out {
        var mk: u8[4] = [0x37, 0xfa, 0x21, 0x3d];
        let _ = random_bytes(mk[..]);
        wire.push(0x80 | op);
        if pay.len <= 125 {
            wire.push((0x80 | (pay.len as! u8)));
        } else if pay.len <= 65535 {
            wire.push(0x80 | 126);
            wire.push(((pay.len >> 8) & 0xff) as! u8);
            wire.push((pay.len & 0xff) as! u8);
        } else { return -1; }
        wire.append(mk[..]);
        for i in pay.len { wire.push(pay[i] ^ mk[i & 3]); }
    } else {
        ws_encode_frame(op, pay[..], wire);
    }
    if (await net::write_async(dst_sock, wire[..], timeout_ms)) != wire.len { return -1; }
    bytes_out += pay.len;
    return 1;
}
