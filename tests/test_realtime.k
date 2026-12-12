import std;
import net;
import kboot_realtime from "..";
import kboot_http;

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
    var resp = kboot_http::Response { .. };
    assert(kboot_http::sse_begin(p, "", "*", resp));
    var cursor: i64 = 0;
    let sent = kboot_realtime::hub_flush_sse(hub, "ws:ws_1:agent-wake", cursor, p);
    assert(sent == 1 && cursor == 1);
    net::close(p);
    var raw: u8[>..] = [];
    loop {
        let n = net::read(c, raw, 4096);
        if n <= 0 { break; }
    }
    net::close(c);
    assert(find(raw, "event: wake\ndata: {\"kinds\":[\"message\"]}\n\n") >= 0);

    print("kboot_realtime tests passed");
}
