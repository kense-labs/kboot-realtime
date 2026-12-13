// KBoot Realtime — Pure-K Redis RESP2 client, WakeHub (content-free wake +
// live event pub/sub fan-out for SSE streams), and RFC 6455 WebSocket framing.

namespace kboot_realtime;

import std;
import net;
import base64;
import json;
import kboot_ddd;
import kboot_http;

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
let WS_OP_TEXT: u8 = 1;
let WS_OP_BINARY: u8 = 2;
let WS_OP_CLOSE: u8 = 8;
let WS_OP_PING: u8 = 9;
let WS_OP_PONG: u8 = 10;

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

// Perform live HTTP -> RFC 6455 WebSocket upgrade over `req.sock`.
fn ws_upgrade_request(req: const kboot_http::Request&, resp: kboot_http::Response&) -> bool {
    let key = trim(kboot_http::req_header(req, "Sec-WebSocket-Key"));
    if key.len == 0 || req.sock <= 0 { return false; }
    var hs: u8[>..] = [];
    ws_upgrade_response(key, hs);
    if !net::write_all(req.sock, hs[..]) { return false; }
    resp.streamed = true;
    resp.handled = true;
    return true;
}

fn ws_send_text(sock: i64, text: const u8[:]) -> bool {
    var frame: u8[>..] = [];
    ws_encode_frame(WS_OP_TEXT, text, frame);
    return net::write_all(sock, frame[..]);
}

// Read one complete WebSocket frame from `sock` using persistent `buf`, auto-replying PONG on PING.
// Returns opcode (>0) on text/binary frame, 8 on close, 0 on EOF/error.
fn ws_recv_frame(sock: i64, buf: u8[>..]&, payload_out: u8[>..]&) -> u8 {
    loop {
        var op: u8 = 0;
        payload_out.clear();
        let consumed = ws_decode_frame(buf[..], op, payload_out);
        if consumed > 0 {
            // Shift remaining buffered bytes forward
            let rem = buf.len - consumed;
            for i in rem { buf[i] = buf[consumed + i]; }
            buf.resize(rem);
            if op == WS_OP_PING {
                var pong: u8[>..] = [];
                ws_encode_pong(payload_out[..], pong);
                let _ = net::write_all(sock, pong[..]);
                continue;
            }
            return op;
        }
        let n = net::read(sock, buf, 8192);
        if n <= 0 { return 0; }
    }
    return 0;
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

fn presence_heartbeat(reg: PresenceRegistry&, channel: const u8[:], member_id: const u8[:],
                      meta_json: const u8[:], now_ms: i64) {
    let ch = kboot_ddd::clip(channel, 127);
    let mid = kboot_ddd::clip(member_id, 63);
    for i in reg.members.len {
        if reg.members[i].channel[..] == ch && reg.members[i].member_id[..] == mid {
            reg.members[i].last_seen_ms = now_ms;
            if meta_json.len > 0 { reg.members[i].meta_json = kboot_ddd::clip(meta_json, 255); }
            return;
        }
    }
    reg.members.push(PresenceMember {
        channel: ch,
        member_id: mid,
        meta_json: if meta_json.len > 0 { kboot_ddd::clip(meta_json, 255) } else { "{}" },
        last_seen_ms: now_ms,
    });
}

fn presence_leave(reg: PresenceRegistry&, channel: const u8[:], member_id: const u8[:]) -> bool {
    for i in reg.members.len {
        if reg.members[i].channel[..] == channel && reg.members[i].member_id[..] == member_id {
            let last = reg.members.len - 1;
            if i != last { reg.members[i] = reg.members[last]; }
            reg.members.resize(last);
            return true;
        }
    }
    return false;
}

fn presence_prune_expired(reg: PresenceRegistry&, ttl_ms: i64, now_ms: i64) -> i64 {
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
    out.push('[');
    var count: i64 = 0;
    for i in reg.members.len {
        let m = reg.members[i];
        if m.channel[..] == channel {
            if count > 0 { out.push(','); }
            out.append("{\"id\":");
            json::format_string(out, m.member_id[..]);
            out.append(",\"last_seen_ms\":");
            json::format_int(out, m.last_seen_ms);
            out.append(",\"meta\":");
            out.append(m.meta_json[..]);
            out.push('}');
            count += 1;
        }
    }
    out.push(']');
    return count;
}

// Decode one WebSocket frame (supports masked client frames & unmasked server frames).
// Returns bytes consumed (>0), 0 if incomplete, -1 if malformed.
fn ws_decode_frame(raw: const u8[:], opcode_out: u8&, payload_out: u8[>..]&) -> i64 {
    if raw.len < 2 { return 0; }
    let op = raw[0] & 0x0F;
    let masked = (raw[1] & 0x80) != 0;
    var plen: i64 = raw[1] & 0x7F;
    var pos: i64 = 2;
    if plen == 126 {
        if raw.len < 4 { return 0; }
        plen = ((raw[2] as i64) << 8) | raw[3];
        pos = 4;
    } else if plen == 127 {
        if raw.len < 10 { return 0; }
        plen = 0;
        for i in 8 { plen = (plen << 8) | raw[2 + i]; }
        pos = 10;
    }
    var mask: u8[4] = [0; 4];
    if masked {
        if raw.len < pos + 4 { return 0; }
        for i in 4 { mask[i] = raw[pos + i]; }
        pos += 4;
    }
    if raw.len < pos + plen { return 0; }
    opcode_out = op;
    for i in plen {
        let b = raw[pos + i];
        payload_out.push(if masked { b ^ mask[i & 3] } else { b });
    }
    return pos + plen;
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

// Parse a RESP2 simple string (+), error (-), integer (:), or bulk string ($).
// Returns 1=value written, 0=nil ($-1), -1=error/malformed.
fn resp_parse_reply(raw: const u8[:], out: u8[>..]&) -> i32 {
    if raw.len < 3 { return -1; }
    let tag = raw[0];
    let nl = find(raw, "\r\n");
    if nl < 0 { return -1; }
    if tag == '+' || tag == ':' {
        out.append(raw[1..nl]);
        return 1;
    }
    if tag == '-' {
        out.append(raw[1..nl]);
        return -1;
    }
    if tag == '$' {
        let n, ok = parse_int(raw[1..nl], 10);
        if !ok { return -1; }
        if n < 0 { return 0; }
        let start = nl + 2;
        if start + n > raw.len { return -1; }
        out.append(raw[start..start + n]);
        return 1;
    }
    return -1;
}

struct RedisClient {
    sock: i64 = -1,
    connected: bool = false,
}

fn redis_connect(host: const u8[:], port: i32, timeout_ms: i32) -> RedisClient {
    let sock = net::connect_tcp(host, port, timeout_ms);
    if sock <= 0 { return RedisClient { .. }; }
    let _ = net::set_timeout(sock, timeout_ms, timeout_ms);
    return RedisClient { sock: sock, connected: true };
}

fn redis_close(rc: RedisClient&) {
    if rc.connected && rc.sock > 0 {
        net::close(rc.sock);
    }
    rc.sock = -1;
    rc.connected = false;
}

fn redis_exec_raw(rc: const RedisClient&, wire: const u8[:], out: u8[>..]&) -> i32 {
    if !rc.connected || rc.sock <= 0 { return -1; }
    if !net::write_all(rc.sock, wire) { return -1; }
    var buf: u8[>..] = [];
    let n = net::read(rc.sock, buf, 65536);
    if n <= 0 { return -1; }
    return resp_parse_reply(buf[..], out);
}

fn redis_publish(rc: const RedisClient&, channel: const u8[:], payload: const u8[:]) -> bool {
    var cmd: u8[>..] = [];
    resp_cmd3("PUBLISH", channel, payload, cmd);
    var reply: u8[>..] = [];
    return redis_exec_raw(rc, cmd[..], reply) >= 0;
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
    let cap = if hub.max_history > 0 { hub.max_history } else { 512 };
    let seq = hub.next_seq;
    hub.next_seq += 1;
    let slot = if (cap & (cap - 1)) == 0 { (seq - 1) & (cap - 1) } else { (seq - 1) % cap };
    if hub.events.len >= cap {
        // Steady-state in-place write avoids zero-initializing & copying a 720-byte temporary WakeEvent
        hub.events[slot].seq = seq;
        hub.events[slot].channel = kboot_ddd::clip(channel, 127);
        hub.events[slot].event_name = kboot_ddd::clip(event_name, 63);
        hub.events[slot].created_at_ms = now_ms;
        hub.events[slot].data = kboot_ddd::clip(data_json, 511);
    } else {
        hub.events.push(WakeEvent {
            seq: seq,
            channel: kboot_ddd::clip(channel, 127),
            event_name: kboot_ddd::clip(event_name, 63),
            created_at_ms: now_ms,
            data: kboot_ddd::clip(data_json, 511),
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
    if hub.events.len == 0 || cursor_seq >= hub.next_seq - 1 { return 0; }
    let cap = if hub.max_history > 0 { hub.max_history } else { 512 };
    let oldest = if hub.next_seq - 1 > cap { hub.next_seq - cap } else { 1 };
    let start_seq = if cursor_seq + 1 > oldest { cursor_seq + 1 } else { oldest };

    var batch: u8[>..] = [];
    var sent: i64 = 0;
    var last_seq = cursor_seq;
    var s = start_seq;
    while s < hub.next_seq {
        let slot = (s - 1) % cap;
        if slot < hub.events.len {
            let e = hub.events[slot];
            if e.seq == s && e.channel[..] == channel {
                format(batch, "id: ", e.seq, "\n");
                if e.event_name.len > 0 {
                    format(batch, "event: ", e.event_name[..], "\n");
                }
                let data = e.data[..];
                var pos: i64 = 0;
                while pos <= data.len {
                    let nl = find(data[pos..], "\n");
                    let end = if nl < 0 { data.len } else { pos + nl };
                    format(batch, "data: ", data[pos..end], "\n");
                    if nl < 0 { break; }
                    pos = end + 1;
                }
                batch.push('\n');
                last_seq = e.seq;
                sent += 1;
            }
        }
        s += 1;
    }
    if sent == 0 {
        cursor_seq = hub.next_seq - 1;
        return 0;
    }
    if !net::write_all(sock, batch[..]) {
        return -1;
    }
    cursor_seq = last_seq;
    return sent;
}

// ---------------------------------------------------------------------------
// Live RFC 6455 WebSocket Room Broadcast Hub (`WsHub` — Laravel Reverb style)
// ---------------------------------------------------------------------------

struct WsSubscriber {
    room: u8[..127] = "",
    client_id: u8[..63] = "",
    sock: i64 = -1,
}

root struct WsHub {
    subs: WsSubscriber[>..<] = [],
}

fn ws_hub_subscribe(hub: WsHub&, room: const u8[:], client_id: const u8[:], sock: i64) {
    let r = kboot_ddd::clip(room, 127);
    let cid = kboot_ddd::clip(client_id, 63);
    for i in hub.subs.len {
        if hub.subs[i].sock == sock && hub.subs[i].room[..] == r {
            hub.subs[i].client_id = cid;
            return;
        }
    }
    hub.subs.push(WsSubscriber { room: r, client_id: cid, sock: sock });
}

fn ws_hub_unsubscribe(hub: WsHub&, sock: i64) -> i64 {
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

fn ws_hub_room_count(hub: const WsHub&, room: const u8[:]) -> i64 {
    var n: i64 = 0;
    for i in hub.subs.len {
        if hub.subs[i].room[..] == room { n += 1; }
    }
    return n;
}

// Broadcast a text frame to every subscriber in `room`. Automatically prunes broken sockets.
fn ws_hub_broadcast_text(hub: WsHub&, room: const u8[:], payload: const u8[:]) -> i64 {
    var frame: u8[>..] = [];
    ws_encode_frame(WS_OP_TEXT, payload, frame);
    var sent: i64 = 0;
    var i: i64 = 0;
    while i < hub.subs.len {
        if hub.subs[i].room[..] == room {
            if hub.subs[i].sock > 0 && net::write_all(hub.subs[i].sock, frame[..]) {
                sent += 1;
                i += 1;
            } else {
                swap_remove(hub.subs, i);
            }
        } else {
            i += 1;
        }
    }
    return sent;
}
