import std;
import net;
import kboot_realtime from "..";
import kboot_http;

fn send_ws_expect_close(l: i64, wire: const u8[:], expect_code_hi: u8, expect_code_lo: u8) {
    let cc = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let pp = net::accept(l, 1000);
    assert(net::write_all(cc, wire));
    var b: u8[>..] = [];
    var p: u8[>..] = [];
    assert(kboot_realtime::ws_recv_client_frame(pp, b, p) == 0);
    net::close(pp);
    var rep: u8[>..] = [];
    let _ = net::read(cc, rep, 64);
    net::close(cc);
    if expect_code_hi != 0 || expect_code_lo != 0 {
        assert(rep.len >= 4 && rep[0] == 0x88 && rep[2] == expect_code_hi && rep[3] == expect_code_lo);
    }
}

fn main() {
    // 1. RFC 6455 §1.3 official WebSocket handshake vector!
    var accept: u8[>..] = [];
    kboot_realtime::ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", accept);
    assert(accept[..] == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");

    // 2. WebSocket frame encode/decode round-trip (unmasked + masked)
    var frame: u8[>..] = [];
    kboot_realtime::ws_encode_frame(kboot_realtime::WS_OP_TEXT, "hello kspace", frame);
    var op: u8 = 0;
    var payload: u8[>..] = [];
    let consumed = kboot_realtime::ws_decode_frame(frame[..], op, payload);
    assert(consumed == frame.len && op == kboot_realtime::WS_OP_TEXT && payload[..] == "hello kspace");

    // 3. Redis RESP2 wire codec
    var cmd: u8[>..] = [];
    kboot_realtime::resp_cmd3("PUBLISH", "ws:1:agent-wake", "{\"kinds\":[\"message\"]}", cmd);
    assert(starts_with(cmd, "*3\r\n$7\r\nPUBLISH\r\n"));
    var parsed: u8[>..] = [];
    assert(kboot_realtime::resp_parse_reply("$5\r\nhello\r\n", parsed) == 1 && parsed[..] == "hello");
    assert(kboot_realtime::resp_parse_reply("$-1\r\n", parsed) == 0);

    // 4. WakeHub -> Live SSE loopback flush
    var hub = kboot_realtime::WakeHub { .. };
    let s1 = kboot_realtime::hub_publish_agent_wake(hub, "ws_1", "message");
    let s2 = kboot_realtime::hub_publish_ui_wake(hub, "ws_1", "todos");
    assert(s1 == 1 && s2 == 2);

    let l = net::listen_tcp("127.0.0.1", 0);
    assert(l > 0);
    defer net::close(l);
    let c = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p = net::accept(l, 1000);
    var resp = kboot_http::ResponseSync { .. };
    assert(kboot_http::sse_begin(p, "", "*", resp));
    var cursor: i64 = 0;
    let sent = kboot_realtime::hub_flush_sse(hub, "ws:ws_1:agent-wake", cursor, p);
    assert(sent == 1 && cursor == 2);
    net::close(p);
    var raw: u8[>..] = [];
    loop {
        let n = net::read(c, raw, 4096);
        if n <= 0 { break; }
    }
    net::close(c);
    assert(find(raw, "event: wake\ndata: {\"kinds\":[\"message\"]}\n\n") >= 0);

    // 5. RFC 6455 strict frame validation (RSV bits, 64-bit MSB=1, fragmented control frame)
    var bad_op: u8 = 0;
    var bad_pay: u8[>..] = [];
    var rsv_frame: u8[3] = [0xC1, 0x01, 'a'];
    assert(kboot_realtime::ws_decode_frame(rsv_frame[..], bad_op, bad_pay) == -1);
    var msb_frame: u8[10] = [0x81, 127, 0x80, 0, 0, 0, 0, 0, 0, 1];
    assert(kboot_realtime::ws_decode_frame(msb_frame[..], bad_op, bad_pay) == -1);
    var frag_ping: u8[2] = [0x09, 0x00]; // FIN=0 on PING
    assert(kboot_realtime::ws_decode_frame(frag_ping[..], bad_op, bad_pay) == -1);

    // 6. RESP2 strict framing: reject invalid negative length, missing CRLF, support arrays
    parsed.clear();
    assert(kboot_realtime::resp_parse_reply("$-2\r\n", parsed) == -1);
    assert(kboot_realtime::resp_parse_reply("$5\r\nhelloXX", parsed) == -1);
    parsed.clear();
    assert(kboot_realtime::resp_parse_reply("*2\r\n$3\r\nfoo\r\n$3\r\nbar\r\n", parsed) == 1 && parsed[..] == "foo\nbar");

    // 7. Presence validates JSON metadata (no corrupt truncation) & clips keys consistently
    var preg = kboot_realtime::PresenceRegistry { .. };
    kboot_realtime::presence_heartbeat(preg, "room1", "u1", "{not-json", 1000);
    var pjson: u8[>..] = [];
    assert(kboot_realtime::presence_list_json(preg, "room1", pjson) == 1);
    assert(find(pjson, "\"meta\":{}") >= 0);

    // 8. WakeHub sanitizes SSE event names & bare CR in data
    let s3 = kboot_realtime::hub_publish(hub, "sse:sec", "ok\nevent: fake", "line1\rline2");
    assert(s3 == 3);
    let c2 = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p2 = net::accept(l, 1000);
    var cur2: i64 = 0;
    assert(kboot_realtime::hub_flush_sse(hub, "sse:sec", cur2, p2) == 1);
    net::close(p2);
    var raw2: u8[>..] = [];
    loop {
        let n = net::read(c2, raw2, 4096);
        if n <= 0 { break; }
    }
    net::close(c2);
    assert(find(raw2, "event: okevent: fake\n") >= 0);
    assert(find(raw2, "data: line1\ndata: line2\n\n") >= 0);

    // 9. Fragmented WebSocket message reassembly + strict masked client check + Origin allowlist
    let c3 = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p3 = net::accept(l, 1000);
    // Send two masked fragments: "hel" (FIN=0, TEXT) + "lo!" (FIN=1, CONT) with mask [1,2,3,4]
    var frag_wire: u8[18] = [
        0x01, 0x83, 1, 2, 3, 4, 'h' ^ 1, 'e' ^ 2, 'l' ^ 3,
        0x80, 0x83, 1, 2, 3, 4, 'l' ^ 1, 'o' ^ 2, '!' ^ 3,
    ];
    assert(net::write_all(c3, frag_wire[..]));
    var fbuf: u8[>..] = [];
    var fpay: u8[>..] = [];
    assert(kboot_realtime::ws_recv_client_frame(p3, fbuf, fpay) == kboot_realtime::WS_OP_TEXT && fpay[..] == "hello!");
    // Unmasked client frame must be rejected by ws_recv_client_frame
    var unmasked: u8[4] = [0x81, 0x02, 'n', 'o'];
    assert(net::write_all(c3, unmasked[..]));
    assert(kboot_realtime::ws_recv_client_frame(p3, fbuf, fpay) == 0);
    net::close(p3);
    net::close(c3);

    var bad_req = kboot_http::RequestSync { method: "GET", sock: 999, .. };
    bad_req.headers.push(kboot_http::HeaderKV { name: "Upgrade", value: "websocket" });
    bad_req.headers.push(kboot_http::HeaderKV { name: "Connection", value: "Upgrade" });
    bad_req.headers.push(kboot_http::HeaderKV { name: "Sec-WebSocket-Version", value: "13" });
    bad_req.headers.push(kboot_http::HeaderKV { name: "Sec-WebSocket-Key", value: "dGhlIHNhbXBsZSBub25jZQ==" });
    bad_req.headers.push(kboot_http::HeaderKV { name: "Origin", value: "https://evil.example" });
    var bad_resp = kboot_http::ResponseSync { .. };
    assert(!kboot_realtime::ws_upgrade_request_with_origin(bad_req, bad_resp, "https://app.kense.ai"));

    // Pass-2 regressions: non-minimal WS length, oversized -2, invalid Close frame code, WakeHub trim, WsHub conn_gen
    var nonmin126: u8[14] = [0x81, 126, 0, 10, '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];
    assert(kboot_realtime::ws_decode_frame(nonmin126[..], bad_op, bad_pay) == -1);
    var fin_o = false; var mask_o = false;
    var big_hdr: u8[4] = [0x81, 126, 0x04, 0x00]; // 1024 bytes > max 128
    assert(kboot_realtime::ws_decode_frame_ex(big_hdr[..], 128, fin_o, mask_o, bad_op, bad_pay) == -2);
    assert(!kboot_realtime::ws_is_valid_close_code(1005) && kboot_realtime::ws_is_valid_close_code(1000));
    var ws_hub = kboot_realtime::WsHub { .. };
    kboot_realtime::ws_hub_subscribe(ws_hub, "r1", "c1", 42);
    let g1 = ws_hub.subs[0].conn_gen;
    kboot_realtime::ws_hub_subscribe(ws_hub, "r1", "c1", 42);
    assert(ws_hub.subs[0].conn_gen > g1);

    // Pass-3 regressions: >256 PING heartbeats on idle connection do not trigger 1002; ws_hub_close_client removes sub
    let c4 = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p4 = net::accept(l, 1000);
    var hb_wire: u8[>..] = [];
    for _ in 260 {
        // Masked empty PING frame (FIN=1, op=0x9, MASK=1, len=0, mask=[1,2,3,4])
        hb_wire.push(0x89); hb_wire.push(0x80);
        hb_wire.push(1); hb_wire.push(2); hb_wire.push(3); hb_wire.push(4);
    }
    // Followed by masked TEXT "ok"
    hb_wire.push(0x81); hb_wire.push(0x82);
    hb_wire.push(1); hb_wire.push(2); hb_wire.push(3); hb_wire.push(4);
    hb_wire.push('o' ^ 1); hb_wire.push('k' ^ 2);
    assert(net::write_all(c4, hb_wire[..]));
    var hbuf: u8[>..] = [];
    var hpay: u8[>..] = [];
    assert(kboot_realtime::ws_recv_client_frame(p4, hbuf, hpay) == kboot_realtime::WS_OP_TEXT && hpay[..] == "ok");
    kboot_realtime::ws_hub_subscribe(ws_hub, "r2", "c2", p4);
    assert(ws_hub.subs.len == 2);
    kboot_realtime::ws_hub_close_client(ws_hub, p4);
    assert(ws_hub.subs.len == 1);
    net::close(c4);

    // Pass-4 regressions: invalid UTF-8 in WS TEXT and CLOSE reason rejected with Close 1007
    let c5 = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p5 = net::accept(l, 1000);
    var bad_utf8: u8[8] = [0x81, 0x82, 1, 2, 3, 4, 0xFF ^ 1, 0xFE ^ 2];
    assert(net::write_all(c5, bad_utf8[..]));
    var ubuf: u8[>..] = [];
    var upay: u8[>..] = [];
    assert(kboot_realtime::ws_recv_client_frame(p5, ubuf, upay) == 0);
    net::close(p5);
    var close_rep: u8[>..] = [];
    let _ = net::read(c5, close_rep, 64);
    net::close(c5);
    assert(close_rep.len >= 4 && close_rep[0] == 0x88 && close_rep[2] == 0x03 && close_rep[3] == 0xEF); // 1007 = 0x03EF

    // RESP2 edge cases: null array *-1, array with -ERR element, incomplete/oversized line
    parsed.clear();
    assert(kboot_realtime::resp_parse_reply("*-1\r\n", parsed) == 0);
    parsed.clear();
    assert(kboot_realtime::resp_parse_reply("*2\r\n+OK\r\n-ERR fail\r\n", parsed) == -1);
    parsed.clear();
    assert(kboot_realtime::resp_parse_reply("+INCOMPLETE", parsed) == -1);

    // Wave-3 coverage Part B: WS 126/65536 length encoding, SHA-1 >64B, UTF-8 2B/3B/4B valid & invalid,
    // all RFC 6455 close/control/fragmentation error paths
    var big126: u8[>..] = [];
    for _ in 200 { big126.push('a'); }
    var f126: u8[>..] = [];
    kboot_realtime::ws_encode_frame(kboot_realtime::WS_OP_TEXT, big126[..], f126);
    assert(f126[1] == 126);
    var big64k: u8[>..] = [];
    for _ in 66000 { big64k.push('b'); }
    var f64k: u8[>..] = [];
    kboot_realtime::ws_encode_frame(kboot_realtime::WS_OP_BINARY, big64k[..], f64k);
    assert(f64k[1] == 127);

    // Multi-block SHA-1 (>64 bytes)
    var sha_big: u8[>..] = [];
    kboot_realtime::ws_accept_key("0123456789abcdef0123456789abcdef0123456789abcdef", sha_big);
    assert(sha_big.len > 0);

    // Valid 2B/3B/4B UTF-8 & invalid 2B/3B/4B UTF-8
    let c_utf = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p_utf = net::accept(l, 1000);
    // Masked valid UTF-8: café中😀 (0xC3 0xA9 0xE4 0xB8 0xAD 0xF0 0x9F 0x98 0x80) with mask [0,0,0,0]
    var ok_u: u8[15] = [0x81, 0x89, 0, 0, 0, 0, 0xC3, 0xA9, 0xE4, 0xB8, 0xAD, 0xF0, 0x9F, 0x98, 0x80];
    assert(net::write_all(c_utf, ok_u[..]));
    // Followed by masked PONG (ignored), then masked CLOSE 1000 "bye"
    var pong_and_close: u8[17] = [
        0x8A, 0x80, 0, 0, 0, 0,
        0x88, 0x85, 0, 0, 0, 0, 0x03, 0xE8, 'b', 'y', 'e',
    ];
    assert(net::write_all(c_utf, pong_and_close[..]));
    var ub2: u8[>..] = []; var up2: u8[>..] = [];
    assert(kboot_realtime::ws_recv_client_frame(p_utf, ub2, up2) == kboot_realtime::WS_OP_TEXT && up2.len == 9);
    assert(kboot_realtime::ws_recv_client_frame(p_utf, ub2, up2) == kboot_realtime::WS_OP_CLOSE);
    net::close(p_utf); net::close(c_utf);

    // Protocol error close paths:
    // 1. Close with 1-byte payload -> 1002
    var cl_1b: u8[7] = [0x88, 0x81, 0, 0, 0, 0, 0x03];
    send_ws_expect_close(l, cl_1b[..], 0x03, 0xEA);
    // 2. Close with invalid code 1005 -> 1002
    var cl_1005: u8[8] = [0x88, 0x82, 0, 0, 0, 0, 0x03, 0xED];
    send_ws_expect_close(l, cl_1005[..], 0x03, 0xEA);
    // 3. Close with invalid UTF-8 reason -> 1007
    var cl_badu: u8[10] = [0x88, 0x84, 0, 0, 0, 0, 0x03, 0xE8, 0xC3, 0x28];
    send_ws_expect_close(l, cl_badu[..], 0x03, 0xEF);
    // 4. Unexpected continuation frame -> 1002
    var bad_cont: u8[7] = [0x80, 0x81, 0, 0, 0, 0, 'a'];
    send_ws_expect_close(l, bad_cont[..], 0x03, 0xEA);
    // 5. Unknown opcode 0x05 -> 1002
    var bad_op5: u8[7] = [0x85, 0x81, 0, 0, 0, 0, 'a'];
    send_ws_expect_close(l, bad_op5[..], 0x03, 0xEA);
    // 6. New data frame while fragmented -> 1002
    var mid_data: u8[14] = [0x01, 0x81, 0, 0, 0, 0, 'a', 0x81, 0x81, 0, 0, 0, 0, 'b'];
    send_ws_expect_close(l, mid_data[..], 0x03, 0xEA);
    // 7. Invalid 3-byte & 4-byte UTF-8 in TEXT -> 1007
    var bad_u3: u8[9] = [0x81, 0x83, 0, 0, 0, 0, 0xED, 0xA0, 0x80];
    send_ws_expect_close(l, bad_u3[..], 0x03, 0xEF);
    var bad_u4: u8[10] = [0x81, 0x84, 0, 0, 0, 0, 0xF4, 0x90, 0x80, 0x80];
    send_ws_expect_close(l, bad_u4[..], 0x03, 0xEF);
    // 8. Oversized payload (>max) -> 1009 (0x03F1)
    var huge_hdr: u8[14] = [0x82, 0xFF, 0, 0, 0, 0, 0x02, 0, 0, 0, 0, 0, 0, 0];
    send_ws_expect_close(l, huge_hdr[..], 0x03, 0xF1);
    // 9. RSV bit set -> 1002
    var bad_rsv: u8[7] = [0xC1, 0x81, 0, 0, 0, 0, 'a'];
    send_ws_expect_close(l, bad_rsv[..], 0x03, 0xEA);

    // Wave-3 coverage Part C: Presence refresh + leave + WakeHub idle flush + WsHub dead-peer prune
    kboot_realtime::presence_heartbeat(preg, "room1", "u1", "{\"ok\":1}", 2000);
    assert(kboot_realtime::presence_leave(preg, "room1", "u1"));
    assert(!kboot_realtime::presence_leave(preg, "room1", "u1"));
    var p_none: u8[>..] = [];
    assert(kboot_realtime::presence_list_json(preg, "room1", p_none) == 0);

    // WakeHub idle flush (sent==0)
    var cur_idle: i64 = 100;
    assert(kboot_realtime::hub_flush_sse(hub, "ws:ws_1:agent-wake", cur_idle, -1) == 0);

    // WsHub broadcast prunes dead/closed socket cleanly
    let c_dead = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p_dead = net::accept(l, 1000);
    net::close(p_dead);
    net::close(c_dead);
    kboot_realtime::ws_hub_subscribe(ws_hub, "deadroom", "dc1", p_dead);
    assert(kboot_realtime::ws_hub_room_count(ws_hub, "deadroom") == 1);
    let b_sent = kboot_realtime::ws_hub_broadcast_text(ws_hub, "deadroom", "ping");
    assert(b_sent == 0 && kboot_realtime::ws_hub_room_count(ws_hub, "deadroom") == 0);

    // Full WS upgrade handshake success + ws_send_text + ws_recv_frame + ws_hub_unsubscribe + presence_prune_expired + Redis disconnected error
    let c_up = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p_up = net::accept(l, 1000);
    var ok_req = kboot_http::RequestSync { method: "GET", sock: p_up, .. };
    ok_req.headers.push(kboot_http::HeaderKV { name: "Upgrade", value: "websocket" });
    ok_req.headers.push(kboot_http::HeaderKV { name: "Connection", value: "keep-alive, Upgrade" });
    ok_req.headers.push(kboot_http::HeaderKV { name: "Sec-WebSocket-Version", value: "13" });
    ok_req.headers.push(kboot_http::HeaderKV { name: "Sec-WebSocket-Key", value: "dGhlIHNhbXBsZSBub25jZQ==" });
    var ok_resp = kboot_http::ResponseSync { .. };
    assert(kboot_realtime::ws_upgrade_request(ok_req, ok_resp));
    assert(kboot_realtime::ws_send_text(p_up, "hi-ws"));
    var c_frame: u8[10] = [0x81, 0x84, 0, 0, 0, 0, 'p', 'o', 'n', 'g'];
    assert(net::write_all(c_up, c_frame[..]));
    var rf_buf: u8[>..] = []; var rf_pay: u8[>..] = [];
    assert(kboot_realtime::ws_recv_frame(p_up, rf_buf, rf_pay) == kboot_realtime::WS_OP_TEXT && rf_pay[..] == "pong");
    kboot_realtime::ws_hub_subscribe(ws_hub, "live_r", "cu", p_up);
    assert(kboot_realtime::ws_hub_unsubscribe(ws_hub, p_up) == 1);
    net::close(p_up); net::close(c_up);

    kboot_realtime::presence_heartbeat(preg, "room_pr", "u_old", "{}", 100);
    assert(kboot_realtime::presence_prune_expired(preg, 100, 500) == 1);

    // Mid-fragmentation control burst >256 triggers Close 1002
    var frag_burst: u8[>..] = [];
    frag_burst.push(0x01); frag_burst.push(0x81);
    frag_burst.push(0); frag_burst.push(0); frag_burst.push(0); frag_burst.push(0);
    frag_burst.push('a');
    for _ in 260 {
        frag_burst.push(0x8A); frag_burst.push(0x80);
        frag_burst.push(0); frag_burst.push(0); frag_burst.push(0); frag_burst.push(0);
    }
    send_ws_expect_close(l, frag_burst[..], 0x03, 0xEA);

    // Disconnected Redis error path + incomplete RESP array
    var disc_rc = kboot_realtime::RedisClient { .. };
    var drep: u8[>..] = [];
    assert(kboot_realtime::redis_exec(disc_rc, "*1\r\n$4\r\nPING\r\n", drep) == -1);
    assert(kboot_realtime::redis_exec_raw(disc_rc, "*1\r\n$4\r\nPING\r\n", drep) == -1);
    parsed.clear();
    assert(kboot_realtime::resp_parse_reply("*2\r\n$5\r\nhello\r\n$5\r\ninc", parsed) == -1);

    // WS: control frame >125B (1002), fragmented binary message (valid)
    var big_ctrl: u8[8] = [0x89, 0xFE, 0x00, 0x80, 0, 0, 0, 0];
    send_ws_expect_close(l, big_ctrl[..], 0x03, 0xEA);
    let c_bf = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p_bf = net::accept(l, 1000);
    var bin_frags: u8[16] = [
        0x02, 0x82, 0, 0, 0, 0, 0xDE, 0xAD,
        0x80, 0x82, 0, 0, 0, 0, 0xBE, 0xEF,
    ];
    assert(net::write_all(c_bf, bin_frags[..]));
    var bfb: u8[>..] = []; var bfp: u8[>..] = [];
    assert(kboot_realtime::ws_recv_client_frame(p_bf, bfb, bfp) == kboot_realtime::WS_OP_BINARY && bfp.len == 4);
    net::close(p_bf); net::close(c_bf);

    // WakeHub: cursor_seq < head_seq with non-matching channel advances cursor_seq; writing to closed sock returns -1
    var cur_adv: i64 = 0;
    assert(kboot_realtime::hub_flush_sse(hub, "ws:no_such_channel", cur_adv, -1) == 0 && cur_adv > 0);
    var cur_dead: i64 = 0;
    assert(kboot_realtime::hub_flush_sse(hub, "ws:ws_1:agent-wake", cur_dead, p_dead) == -1);

    // Fragmented WS text message with invalid UTF-8 across fragments triggers Close 1007 (L418-421)
    let c_ov = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p_ov = net::accept(l, 1000);
    var ov_wire: u8[16] = [
        0x01, 0x82, 0, 0, 0, 0, 'a', 0xC3,
        0x80, 0x82, 0, 0, 0, 0, 'x', 'y',
    ];
    assert(net::write_all(c_ov, ov_wire[..]));
    var ov_buf: u8[>..] = []; var ov_pay: u8[>..] = [];
    assert(kboot_realtime::ws_recv_frame_ex(p_ov, ov_buf, true, ov_pay) == 0);
    net::close(p_ov); net::close(c_ov);

    // Pass-5 regressions: ws_upgrade rejects HTTP/1.0; WsHub fenced close prevents double-close and foreign FD-reuse kills
    var r10 = kboot_http::RequestSync { method: "GET", http_version: "HTTP/1.0", sock: 1, .. };
    var rs10 = kboot_http::ResponseSync { .. };
    assert(!kboot_realtime::ws_upgrade_request_with_origin(r10, rs10, ""));

    var fhub = kboot_realtime::WsHub { .. };
    let c_fg = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p_fg = net::accept(l, 1000);
    let g1 = kboot_realtime::ws_hub_subscribe_gen(fhub, "roomA", "c1", p_fg);
    assert(g1 > 0);
    // Re-subscribe same FD with a new generation (simulating recycled session) and confirm stale g1 close is rejected
    let g2 = kboot_realtime::ws_hub_subscribe_gen(fhub, "roomA", "c2", p_fg);
    assert(g2 > g1);
    assert(!kboot_realtime::ws_hub_close_client_fenced(fhub, p_fg, g1));
    assert(kboot_realtime::ws_hub_room_count(fhub, "roomA") == 1);
    assert(kboot_realtime::ws_hub_close_client_fenced(fhub, p_fg, g2));
    assert(!kboot_realtime::ws_hub_close_client_fenced(fhub, p_fg, g2)); // idempotent: never double-closes!
    assert(kboot_realtime::ws_hub_room_count(fhub, "roomA") == 0);
    net::close(c_fg);

    // Fluent UFCS PresenceRegistry & WsHub chaining
    var fl_preg = kboot_realtime::PresenceRegistry { .. };
    fl_preg.heartbeat("r_fl", "u1", "{\"a\":1}", 100)
           .heartbeat("r_fl", "u2", "{\"a\":2}", 200);
    var fl_plist: u8[>..] = [];
    assert(fl_preg.list_json("r_fl", fl_plist) == 2);
    assert(fl_preg.leave("r_fl", "u1") && fl_preg.prune(50, 500) == 1);

    let c_fh = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p_fh = net::accept(l, 1000);
    fhub.subscribe("roomF", "c1", p_fh);
    assert(fhub.room_count("roomF") == 1 && fhub.broadcast_text("roomF", "hi") == 1);
    assert(fhub.unsubscribe(p_fh) == 1);
    let fg = fhub.subscribe_gen("roomF", "c2", p_fh);
    assert(fg > 0 && fhub.close_client_fenced(p_fh, fg));
    let _ = fhub.close_client(-1);
    net::close(c_fh);

    // Kense OS Tenant-Scoped WS Rooms & Instant Actor Revocation (STK-20 / M1)
    var rkey_a: u8[>..] = [];
    var rkey_b: u8[>..] = [];
    assert(kboot_realtime::ws_tenant_room_key("orgA", "app", "models", rkey_a));
    assert(kboot_realtime::ws_tenant_room_key("orgB", "app", "models", rkey_b));
    assert(rkey_a[..] != rkey_b[..]);
    let c_ta = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p_ta = net::accept(l, 1000);
    let c_tb = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
    let p_tb = net::accept(l, 1000);
    let _ = fhub.subscribe_gen(rkey_a[..], "alice", p_ta);
    let _ = fhub.subscribe_gen(rkey_b[..], "alice", p_tb);
    // Revoking alice in orgA/app closes ONLY orgA/app, leaving orgB/app untouched!
    assert(kboot_realtime::ws_hub_revoke_tenant_actor(fhub, "orgA", "app", "alice") == 1);
    assert(fhub.room_count(rkey_a[..]) == 0 && fhub.room_count(rkey_b[..]) == 1);
    assert(kboot_realtime::ws_hub_revoke_tenant_actor(fhub, "orgB", "app", "alice") == 1);
    assert(fhub.room_count(rkey_b[..]) == 0);
    net::close(c_ta); net::close(c_tb);

    // LayeredCache L1 + Epoch-Fenced Invalidation (offline L2 unit test; live Redis tested in test-live-infra)
    var lc = kboot_realtime::LayeredCache { .. };
    var rc_off = kboot_realtime::RedisClient { .. };
    assert(kboot_realtime::layered_cache_put(lc, rc_off, "k:orgA:pol", "allow", 60, 1000));
    var cval: u8[>..] = [];
    assert(kboot_realtime::layered_cache_get(lc, rc_off, "k:orgA:pol", 5000, 1500, cval) == kboot_realtime::CACHE_HIT_L1);
    assert(cval[..] == "allow" && lc.l1_hits == 1);
    // TTL expiration evicts L1 cleanly
    assert(kboot_realtime::layered_cache_get(lc, rc_off, "k:orgA:pol", 5000, 62000, cval) == kboot_realtime::CACHE_MISS);
    // Single-key invalidation
    assert(kboot_realtime::layered_cache_put(lc, rc_off, "k:orgA:pol2", "v2", 60, 1000));
    assert(kboot_realtime::layered_cache_invalidate(lc, rc_off, "k:orgA:pol2"));
    assert(kboot_realtime::layered_cache_get(lc, rc_off, "k:orgA:pol2", 5000, 1100, cval) == kboot_realtime::CACHE_MISS);
    // O(1) epoch bump instantly invalidates all stale L1 entries
    assert(kboot_realtime::layered_cache_put(lc, rc_off, "k:orgA:p3", "v3", 60, 1000));
    let ep2 = kboot_realtime::layered_cache_bump_epoch(lc);
    assert(ep2 == 2);
    assert(kboot_realtime::layered_cache_get(lc, rc_off, "k:orgA:p3", 5000, 1100, cval) == kboot_realtime::CACHE_MISS);

    // SingleFlight cache-aside loader: executes loader once on miss, then serves L1 without re-loading
    var sf_loads: i64 = 0;
    var sf_hk: i32 = 0;
    assert(kboot_realtime::layered_cache_get_or_load(lc, rc_off, "k:hot", 60, 2000, cval, sf_hk) { out =>
        sf_loads += 1;
        out.append("computed-v1");
        true
    });
    assert(sf_loads == 1 && sf_hk == kboot_realtime::CACHE_MISS && cval[..] == "computed-v1");
    assert(kboot_realtime::layered_cache_get_or_load(lc, rc_off, "k:hot", 60, 2100, cval, sf_hk) { out =>
        sf_loads += 1;
        out.append("should-not-run");
        true
    });
    assert(sf_loads == 1 && sf_hk == kboot_realtime::CACHE_HIT_L1 && cval[..] == "computed-v1");

    // Idiomatic `using` / `dispose()` for RedisClient, AsyncRedisClient & WsTunnelGuard + AsyncLayeredCache
    {
        using var rc_sync = kboot_realtime::RedisClient { .. };
        let _ = rc_sync.connected;
        using var rc_u = kboot_realtime::AsyncRedisClient { .. };
        var alc = kboot_realtime::AsyncLayeredCache { .. };
        assert(kboot_realtime::layered_cache_put_async(alc, rc_u, "k:async:1", "val1", 60, 1000).join());
        var aval: u8[>..] = [];
        assert(kboot_realtime::layered_cache_get_async(alc, rc_u, "k:async:1", 5000, 1200, aval).join() == kboot_realtime::CACHE_HIT_L1);
        assert(aval[..] == "val1" && alc.l1_hits == 1);
        assert(kboot_realtime::layered_cache_invalidate_async(alc, rc_u, "k:async:1").join());
        assert(kboot_realtime::layered_cache_get_async(alc, rc_u, "k:async:1", 5000, 1300, aval).join() == kboot_realtime::CACHE_MISS);
    }
    {
        let c1 = net::connect_tcp("127.0.0.1", net::local_port(l), 1000);
        let p1 = net::accept(l, 1000);
        using var tun = kboot_realtime::ws_tunnel_guard_open(c1, p1);
        assert(tun.stop_ptr != 0);
        kboot_realtime::ws_tunnel_guard_revoke(tun);
        assert(ffi::atomic_load_i64(tun.stop_ptr) == 1);
    }

    print("kboot_realtime tests passed");
}
