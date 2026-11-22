//! Byte-level capture fixtures, generated rather than collected.
//!
//! Every sample is synthesised here so the repository holds no captured user
//! traffic (TECH-004 §10.3): the frames are well-formed Ethernet + IPv4 + TCP
//! with real checksums over addresses from RFC 5737's documentation space, and
//! the payload is filler. The malformed and truncated variants are the honest
//! failure shapes an engine has to survive: a container it cannot recognise and
//! a record that ends before the length header promised.
//!
//! The module is included with `#[path]` by the test targets that need it, so it
//! depends on nothing outside `std` and may carry functions one target does not
//! use.
#![allow(dead_code)]

/// One sample: the identifier `sample.yaml` describes, its file name and bytes.
pub struct Fixture {
    pub id: &'static str,
    pub file: &'static str,
    pub bytes: Vec<u8>,
}

/// The documentation-space pair every sample talks between.
pub const CLIENT: [u8; 4] = [10, 0, 0, 1];
pub const CLIENT_PORT: u16 = 1234;
pub const SERVER: [u8; 4] = [10, 0, 0, 2];
pub const SERVER_PORT: u16 = 443;
/// Common epoch base, so timestamps read as a plausible capture time.
pub const BASE_SECONDS: u32 = 1_700_000_000;
/// TCP flags as the engine reports them.
pub const SYN: u8 = 0x02;
pub const SYN_ACK: u8 = 0x12;
pub const ACK: u8 = 0x10;
pub const PUSH_ACK: u8 = 0x18;
pub const FIN_ACK: u8 = 0x11;
pub const RST: u8 = 0x04;
pub const RST_ACK: u8 = 0x14;

/// pcap global header, little-endian magic, Ethernet on the wire.
pub fn global_header() -> Vec<u8> {
    let mut header = Vec::with_capacity(24);
    header.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes()); // microseconds format
    header.extend_from_slice(&2u16.to_le_bytes()); // major
    header.extend_from_slice(&4u16.to_le_bytes()); // minor
    header.extend_from_slice(&0u32.to_le_bytes()); // thiszone
    header.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    header.extend_from_slice(&262_144u32.to_le_bytes()); // snaplen
    header.extend_from_slice(&1u32.to_le_bytes()); // DLT_EN10MB
    header
}

/// One RFC 791 header with a correct checksum over its own bytes.
fn ipv4(source: [u8; 4], destination: [u8; 4], payload_len: usize) -> Vec<u8> {
    let total = 20 + payload_len;
    let mut header = vec![
        0x45,
        0x00,
        (total >> 8) as u8,
        total as u8,
        0x00,
        0x01, // identification
        0x40,
        0x00, // do-not-fragment
        64,
        6, // next protocol: TCP
        0x00,
        0x00, // checksum placeholder
    ];
    header.extend_from_slice(&source);
    header.extend_from_slice(&destination);
    let sum = inet_checksum(&header);
    header[10] = (sum >> 8) as u8;
    header[11] = sum as u8;
    header
}

/// One RFC 793 segment with a checksum over its pseudo-header.
#[allow(clippy::too_many_arguments)]
fn tcp(
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    acknowledge: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
    source: [u8; 4],
    destination: [u8; 4],
) -> Vec<u8> {
    let mut segment = Vec::with_capacity(20 + payload.len());
    segment.extend_from_slice(&source_port.to_be_bytes());
    segment.extend_from_slice(&destination_port.to_be_bytes());
    segment.extend_from_slice(&sequence.to_be_bytes());
    segment.extend_from_slice(&acknowledge.to_be_bytes());
    segment.push(0x50); // data offset: 20 bytes, no options
    segment.push(flags);
    segment.extend_from_slice(&window.to_be_bytes()); // window
    segment.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    segment.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
    segment.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + segment.len());
    pseudo.extend_from_slice(&source);
    pseudo.extend_from_slice(&destination);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&segment);
    let sum = inet_checksum(&pseudo);
    let offset = 16;
    segment[offset] = (sum >> 8) as u8;
    segment[offset + 1] = sum as u8;
    segment
}

/// One Ethernet frame carrying the given IP payload.
fn ethernet(source_mac: u8, destination_mac: u8, ip: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + ip.len());
    frame.extend_from_slice(&[0x0a, 0, 0, 0, 0, destination_mac]);
    frame.extend_from_slice(&[0x0a, 0, 0, 0, 0, source_mac]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(ip);
    frame
}

/// A record header plus the frame it stores.
fn record(seconds: u32, micros: u32, frame: &[u8]) -> Vec<u8> {
    let mut block = Vec::with_capacity(16 + frame.len());
    block.extend_from_slice(&seconds.to_le_bytes());
    block.extend_from_slice(&micros.to_le_bytes());
    block.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    block.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    block.extend_from_slice(frame);
    block
}

/// One client-to-server or server-to-client frame at the default full window.
fn packet(
    seconds: u32,
    micros: u32,
    from_client: bool,
    sequence: u32,
    acknowledge: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    packet_w(
        seconds,
        micros,
        from_client,
        sequence,
        acknowledge,
        flags,
        65_535,
        payload,
    )
}

/// One client-to-server or server-to-client frame, fully assembled.
#[allow(clippy::too_many_arguments)]
fn packet_w(
    seconds: u32,
    micros: u32,
    from_client: bool,
    sequence: u32,
    acknowledge: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let (source, destination, source_port, destination_port, source_mac, destination_mac) =
        if from_client {
            (CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, 1u8, 2u8)
        } else {
            (SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, 2u8, 1u8)
        };
    let transport = tcp(
        source_port,
        destination_port,
        sequence,
        acknowledge,
        flags,
        window,
        payload,
        source,
        destination,
    );
    let mut ip_packet = ipv4(source, destination, transport.len());
    ip_packet.extend_from_slice(&transport);
    record(
        seconds,
        micros,
        &ethernet(source_mac, destination_mac, &ip_packet),
    )
}

/// The basic handshake plus one request, one response and one close.
pub fn basic_tcp() -> Vec<u8> {
    let request = vec![b'G'; 40];
    let response = vec![b'R'; 20];
    let mut bytes = global_header();
    bytes.extend_from_slice(&handshake_frames(&request, &response));
    bytes
}

/// The six records of the basic sample, in the order they appear on the wire.
fn handshake_frames(request: &[u8], response: &[u8]) -> Vec<u8> {
    let mut blocks = Vec::new();
    blocks.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    blocks.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    blocks.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    blocks.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        request,
    ));
    blocks.extend(packet(
        BASE_SECONDS,
        40_000,
        false,
        5_001,
        1_041,
        PUSH_ACK,
        response,
    ));
    blocks.extend(packet(
        BASE_SECONDS,
        50_000,
        true,
        1_041,
        5_021,
        FIN_ACK,
        &[],
    ));
    blocks
}

/// A capture whose last record announces more bytes than the file stores.
pub fn truncated_tcp() -> Vec<u8> {
    let request = vec![b'G'; 40];
    let response = vec![b'R'; 20];
    let mut bytes = global_header();
    let blocks = handshake_frames(&request, &response);
    // The first five records stay intact; the sixth is cut inside its frame.
    let keep = blocks.len() - 34;
    bytes.extend_from_slice(&blocks[..keep]);
    bytes
}

/// A file whose container signature is not pcap at all.
pub fn malformed() -> Vec<u8> {
    let mut bytes = vec![0u8; 4]; // no known magic
    bytes.extend_from_slice(&[0xff; 20]);
    bytes.extend_from_slice(b"not a capture file");
    bytes
}

/// A valid container with nothing inside it.
pub fn empty() -> Vec<u8> {
    global_header()
}

/// A clean three-way handshake and a graceful close, no payload.
pub fn handshake() -> Vec<u8> {
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        FIN_ACK,
        &[],
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        40_000,
        false,
        5_001,
        1_002,
        FIN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 50_000, true, 1_002, 5_002, ACK, &[]));
    bytes
}

/// A SYN that never draws a SYN-ACK: the connection attempt goes unanswered.
pub fn failed_handshake() -> Vec<u8> {
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(BASE_SECONDS, 100_000, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(BASE_SECONDS, 300_000, true, 1_000, 0, SYN, &[]));
    bytes
}

/// A data byte re-sent after it had already been acknowledged (§9.1).
pub fn retransmission() -> Vec<u8> {
    let request = vec![b'G'; 40];
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    // The segment is offered once, then re-offered from the same sequence.
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &request,
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        230_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &request,
    ));
    bytes.extend(packet(BASE_SECONDS, 240_000, false, 5_001, 1_041, ACK, &[]));
    bytes
}

/// Three identical pure acknowledgements while data stays unacknowledged (§10.1).
pub fn duplicate_ack() -> Vec<u8> {
    let first = vec![b'A'; 20];
    let second = vec![b'B'; 20];
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &first,
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        40_000,
        true,
        1_021,
        5_001,
        PUSH_ACK,
        &second,
    ));
    // The receiver keeps acknowledging the first hole, three times over.
    for step in 0..3 {
        bytes.extend(packet_w(
            BASE_SECONDS,
            50_000 + step * 10_000,
            false,
            5_001,
            1_021,
            ACK,
            65_535,
            &[],
        ));
    }
    bytes
}

/// The receiver advertises a zero window, then reopens it (§11.1).
pub fn zero_window() -> Vec<u8> {
    let request = vec![b'G'; 40];
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &request,
    ));
    // An acknowledgement that also closes the receive window entirely.
    bytes.extend(packet_w(
        BASE_SECONDS,
        40_000,
        false,
        5_001,
        1_041,
        ACK,
        0,
        &[],
    ));
    // And the window update that reopens it.
    bytes.extend(packet_w(
        BASE_SECONDS,
        140_000,
        false,
        5_001,
        1_041,
        ACK,
        32_768,
        &[],
    ));
    bytes
}

/// A connection the peer refuses outright with an RST.
pub fn reset() -> Vec<u8> {
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(BASE_SECONDS, 10_000, false, 0, 1_001, RST_ACK, &[]));
    bytes
}

/// Traffic seen in only one direction: the return path was never captured.
pub fn one_way() -> Vec<u8> {
    let request = vec![b'G'; 40];
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        true,
        1_001,
        0,
        PUSH_ACK,
        &request,
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_041, 0, FIN_ACK, &[]));
    bytes
}

/// DNS/TLS/HTTP exchange fixture ports.
pub const DNS_CLIENT_PORT: u16 = 51_111;
pub const DNS_SERVER_PORT: u16 = 53;
pub const HTTP_SERVER_PORT: u16 = 80;

/// One RFC 793 UDP datagram with a checksum over its pseudo-header.
fn udp(
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
    source: [u8; 4],
    destination: [u8; 4],
) -> Vec<u8> {
    let length = 8 + payload.len();
    let mut datagram = Vec::with_capacity(length);
    datagram.extend_from_slice(&source_port.to_be_bytes());
    datagram.extend_from_slice(&destination_port.to_be_bytes());
    datagram.extend_from_slice(&(length as u16).to_be_bytes());
    datagram.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    datagram.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + datagram.len());
    pseudo.extend_from_slice(&source);
    pseudo.extend_from_slice(&destination);
    pseudo.push(0);
    pseudo.push(17); // protocol: UDP
    pseudo.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&datagram);
    let sum = inet_checksum(&pseudo);
    // A computed zero is transmitted as 0xFFFF per RFC 768.
    let checksum = if sum == 0 { 0xffff } else { sum };
    datagram[6] = (checksum >> 8) as u8;
    datagram[7] = checksum as u8;
    datagram
}

/// One IPv4 packet with protocol 17 (UDP) instead of 6 (TCP).
fn ipv4_udp(source: [u8; 4], destination: [u8; 4], payload_len: usize) -> Vec<u8> {
    let total = 20 + payload_len;
    let mut header = vec![
        0x45,
        0x00,
        (total >> 8) as u8,
        total as u8,
        0x00,
        0x01,
        0x40,
        0x00,
        64,
        17, // next protocol: UDP
        0x00,
        0x00,
    ];
    header.extend_from_slice(&source);
    header.extend_from_slice(&destination);
    let sum = inet_checksum(&header);
    header[10] = (sum >> 8) as u8;
    header[11] = sum as u8;
    header
}

/// One DNS query record for example.com type A.
fn dns_query(id: u16) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: standard query, RD
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
                                                // Question: 7 example 3 com 0, type A class IN
    msg.push(7);
    msg.extend_from_slice(b"example");
    msg.push(3);
    msg.extend_from_slice(b"com");
    msg.push(0);
    msg.extend_from_slice(&1u16.to_be_bytes()); // type A
    msg.extend_from_slice(&1u16.to_be_bytes()); // class IN
    msg
}

/// One DNS response record (flags + rcode) for example.com type A.
fn dns_response(id: u16, rcode: u8) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&id.to_be_bytes());
    let flags: u16 = 0x8180 | u16::from(rcode & 0x0f); // response, RD, RA, rcode
    msg.extend_from_slice(&flags.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
                                                // NXDOMAIN has no answer, NOERROR has one A record
    let ancount = if rcode == 0 { 1u16 } else { 0 };
    msg.extend_from_slice(&ancount.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
                                                // Question section echoed
    msg.push(7);
    msg.extend_from_slice(b"example");
    msg.push(3);
    msg.extend_from_slice(b"com");
    msg.push(0);
    msg.extend_from_slice(&1u16.to_be_bytes()); // type A
    msg.extend_from_slice(&1u16.to_be_bytes()); // class IN
    if rcode == 0 {
        // Answer: name pointer to offset 12, type A, class IN, TTL 300, length 4
        msg.extend_from_slice(&0xc00cu16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes()); // type A
        msg.extend_from_slice(&1u16.to_be_bytes()); // class IN
        msg.extend_from_slice(&300u32.to_be_bytes()); // TTL
        msg.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        msg.extend_from_slice(&[93, 184, 216, 34]); // A record
    }
    msg
}

/// A pcap record for a UDP exchange (one direction).
#[allow(clippy::too_many_arguments)]
fn udp_packet(
    seconds: u32,
    micros: u32,
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let transport = udp(sport, dport, payload, src, dst);
    let mut ip_packet = ipv4_udp(src, dst, transport.len());
    ip_packet.extend_from_slice(&transport);
    record(seconds, micros, &ethernet(1, 2, &ip_packet))
}

/// Minimal TLS record header: content_type(1) + version(2) + length(2).
fn tls_record(content_type: u8, version: u16, payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(content_type);
    rec.extend_from_slice(&version.to_be_bytes());
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}

/// TLS ClientHello handshake message with SNI=example.com.
fn tls_client_hello_body(tls_version: u16) -> Vec<u8> {
    let mut body = Vec::new();
    // handshake header: type(1) + length(3)
    body.push(1); // ClientHello
    let msg_content = client_hello_content(tls_version);
    let hl = msg_content.len();
    body.push((hl >> 16) as u8);
    body.push((hl >> 8) as u8);
    body.push(hl as u8);
    body.extend_from_slice(&msg_content);
    body
}

fn client_hello_content(tls_version: u16) -> Vec<u8> {
    let mut content = Vec::new();
    content.extend_from_slice(&tls_version.to_be_bytes()); // client version
    content.extend_from_slice(&[0u8; 32]); // random
    content.push(0); // session_id_length
    content.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_length
    content.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    content.push(1); // compression_methods_length
    content.push(0); // null
                     // extensions
    let sni = build_sni_extension(b"example.com");
    let ext_len = sni.len() as u16;
    content.extend_from_slice(&ext_len.to_be_bytes());
    content.extend_from_slice(&sni);
    content
}

fn build_sni_extension(hostname: &[u8]) -> Vec<u8> {
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0000u16.to_be_bytes()); // extension type: server_name
                                                     // server_name_list length + entry
    let name_len = hostname.len();
    let entry_len = 1 + 2 + name_len; // type(1) + length(2) + name
    let ext_data_len = 2 + entry_len; // list_length(2) + entry
    ext.extend_from_slice(&(ext_data_len as u16).to_be_bytes());
    ext.extend_from_slice(&(entry_len as u16).to_be_bytes()); // server_name_list length
    ext.push(0); // host_name type
    ext.extend_from_slice(&(name_len as u16).to_be_bytes());
    ext.extend_from_slice(hostname);
    ext
}

/// TLS ServerHello handshake message.
fn tls_server_hello_body(tls_version: u16) -> Vec<u8> {
    let mut content = Vec::new();
    content.extend_from_slice(&tls_version.to_be_bytes()); // version
    content.extend_from_slice(&[0u8; 32]); // random
    content.push(0); // session_id_length
    content.extend_from_slice(&0x1301u16.to_be_bytes()); // cipher_suite
    content.push(0); // compression_method
    content.extend_from_slice(&0u16.to_be_bytes()); // extensions_length
    let hl = content.len();
    let mut body = vec![2u8]; // ServerHello
    body.push((hl >> 16) as u8);
    body.push((hl >> 8) as u8);
    body.push(hl as u8);
    body.extend_from_slice(&content);
    body
}

/// One record for a custom TCP 5-tuple with arbitrary payload.
#[allow(clippy::too_many_arguments)]
fn tcp_packet(
    seconds: u32,
    micros: u32,
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let transport = tcp(sport, dport, seq, ack, flags, 65_535, payload, src, dst);
    let mut ip_packet = ipv4(src, dst, transport.len());
    ip_packet.extend_from_slice(&transport);
    record(seconds, micros, &ethernet(1, 2, &ip_packet))
}

/// A client-to-server TCP frame using default CLIENT/SERVER addresses.
fn client_tcp(seconds: u32, micros: u32, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    tcp_packet(
        seconds,
        micros,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        SERVER_PORT,
        seq,
        ack,
        flags,
        payload,
    )
}

/// A server-to-client TCP frame using default addresses.
fn server_tcp(seconds: u32, micros: u32, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    tcp_packet(
        seconds,
        micros,
        SERVER,
        CLIENT,
        SERVER_PORT,
        CLIENT_PORT,
        seq,
        ack,
        flags,
        payload,
    )
}

/// A client-to-server TCP frame on port 80 (HTTP).
fn http_client(
    seconds: u32,
    micros: u32,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    tcp_packet(
        seconds,
        micros,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        HTTP_SERVER_PORT,
        seq,
        ack,
        flags,
        payload,
    )
}

/// A server-to-client TCP frame on port 80 (HTTP).
fn http_server(
    seconds: u32,
    micros: u32,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    tcp_packet(
        seconds,
        micros,
        SERVER,
        CLIENT,
        HTTP_SERVER_PORT,
        CLIENT_PORT,
        seq,
        ack,
        flags,
        payload,
    )
}

// ─── Exchange fixtures (A2.8 / PCAP-TEST-033..043) ────────────────────────────

/// dns-normal: UDP query id=0x1234 example.com A + response NOERROR.
pub fn dns_normal() -> Vec<u8> {
    let query = dns_query(0x1234);
    let response = dns_response(0x1234, 0);
    let mut bytes = global_header();
    bytes.extend(udp_packet(
        BASE_SECONDS,
        0,
        CLIENT,
        SERVER,
        DNS_CLIENT_PORT,
        DNS_SERVER_PORT,
        &query,
    ));
    bytes.extend(udp_packet(
        BASE_SECONDS,
        50_000,
        SERVER,
        CLIENT,
        DNS_SERVER_PORT,
        DNS_CLIENT_PORT,
        &response,
    ));
    bytes
}

/// dns-nxdomain: query + response rcode=3.
pub fn dns_nxdomain() -> Vec<u8> {
    let query = dns_query(0x1234);
    let response = dns_response(0x1234, 3);
    let mut bytes = global_header();
    bytes.extend(udp_packet(
        BASE_SECONDS,
        0,
        CLIENT,
        SERVER,
        DNS_CLIENT_PORT,
        DNS_SERVER_PORT,
        &query,
    ));
    bytes.extend(udp_packet(
        BASE_SECONDS,
        50_000,
        SERVER,
        CLIENT,
        DNS_SERVER_PORT,
        DNS_CLIENT_PORT,
        &response,
    ));
    bytes
}

/// dns-timeout: query with no response.
pub fn dns_timeout() -> Vec<u8> {
    let query = dns_query(0x1234);
    let mut bytes = global_header();
    bytes.extend(udp_packet(
        BASE_SECONDS,
        0,
        CLIENT,
        SERVER,
        DNS_CLIENT_PORT,
        DNS_SERVER_PORT,
        &query,
    ));
    bytes
}

/// tls-handshake: TCP 3-way + ClientHello(SNI=example.com) + ServerHello(TLS1.2).
pub fn tls_handshake_exchange() -> Vec<u8> {
    let ch_payload = tls_record(22, 0x0301, &tls_client_hello_body(0x0303));
    let sh_payload = tls_record(22, 0x0303, &tls_server_hello_body(0x0303));
    let mut bytes = global_header();
    // 3-way handshake
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    // ClientHello
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &ch_payload,
    ));
    // ServerHello
    bytes.extend(packet(
        BASE_SECONDS,
        80_000,
        false,
        5_001,
        1_101,
        PUSH_ACK,
        &sh_payload,
    ));
    bytes
}

/// tls-alert: TCP 3-way + ClientHello + Alert(level=2, desc=40).
pub fn tls_alert() -> Vec<u8> {
    let ch_payload = tls_record(22, 0x0301, &tls_client_hello_body(0x0303));
    let alert_body = vec![2u8, 40u8]; // level=fatal, description=handshake_failure
    let alert_payload = tls_record(21, 0x0303, &alert_body);
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &ch_payload,
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        90_000,
        false,
        5_001,
        1_101,
        PUSH_ACK,
        &alert_payload,
    ));
    bytes
}

/// tls-incomplete: TCP 3-way + ClientHello only, no server response.
pub fn tls_incomplete() -> Vec<u8> {
    let ch_payload = tls_record(22, 0x0301, &tls_client_hello_body(0x0303));
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &ch_payload,
    ));
    bytes
}

/// encrypted-tls13: TCP 3-way + ClientHello + ServerHello(TLS1.3) + AppData.
pub fn tls13_encrypted() -> Vec<u8> {
    let ch_payload = tls_record(22, 0x0301, &tls_client_hello_body(0x0304));
    let sh_payload = tls_record(22, 0x0303, &tls_server_hello_body(0x0304));
    // Application data (opaque encrypted payload), continuing the server's
    // sequence space past the ServerHello record.
    let app_data = tls_record(23, 0x0303, &[0xAA; 32]);
    let app_data_seq = 5_001 + u32::try_from(sh_payload.len()).expect("a bounded record");
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &ch_payload,
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        80_000,
        false,
        5_001,
        1_101,
        PUSH_ACK,
        &sh_payload,
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        120_000,
        false,
        app_data_seq,
        1_101,
        PUSH_ACK,
        &app_data,
    ));
    bytes
}

/// http-normal: TCP 3-way + GET / HTTP/1.1 + 200 OK.
pub fn http_normal_exchange() -> Vec<u8> {
    let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    let mut bytes = global_header();
    // 3-way handshake on port 80
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    // GET request
    bytes.extend(http_client(
        BASE_SECONDS,
        30_000,
        1_001,
        5_001,
        PUSH_ACK,
        request,
    ));
    // 200 response
    bytes.extend(http_server(
        BASE_SECONDS,
        80_000,
        5_001,
        1_036,
        PUSH_ACK,
        response,
    ));
    bytes
}

/// http-error: TCP 3-way + GET + 500.
pub fn http_error_exchange() -> Vec<u8> {
    let request = b"GET /api/fail HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let response = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nerror";
    let mut bytes = global_header();
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    bytes.extend(http_client(
        BASE_SECONDS,
        30_000,
        1_001,
        5_001,
        PUSH_ACK,
        request,
    ));
    bytes.extend(http_server(
        BASE_SECONDS,
        90_000,
        5_001,
        1_038,
        PUSH_ACK,
        response,
    ));
    bytes
}

/// http-slow-response: TCP 3-way + GET + response after 500ms.
pub fn http_slow_response() -> Vec<u8> {
    let request = b"GET /slow HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
    let mut bytes = global_header();
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    bytes.extend(http_client(
        BASE_SECONDS,
        30_000,
        1_001,
        5_001,
        PUSH_ACK,
        request,
    ));
    // Response 500ms after request
    bytes.extend(http_server(
        BASE_SECONDS,
        530_000,
        5_001,
        1_027,
        PUSH_ACK,
        response,
    ));
    bytes
}

/// http-keepalive: same TCP flow, two request/response pairs.
pub fn http_keepalive() -> Vec<u8> {
    let req1 = b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na";
    let req2 = b"GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let resp2 = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb";
    let mut bytes = global_header();
    // Each segment continues the sequence space its payload actually occupies,
    // so the sample states a keep-alive conversation and nothing else: an
    // announced length that did not match the payload would read at TCP level
    // as a hole, and PCAP-RULE-TCP-006 would report ordering this sample does
    // not show.
    let req1_len = u32::try_from(req1.len()).expect("a bounded request");
    let resp1_len = u32::try_from(resp1.len()).expect("a bounded response");
    let req2_seq = 1_001 + req1_len;
    let resp2_seq = 5_001 + resp1_len;
    // 3-way
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    // Request 1
    bytes.extend(http_client(
        BASE_SECONDS,
        30_000,
        1_001,
        5_001,
        PUSH_ACK,
        req1,
    ));
    // Response 1
    bytes.extend(http_server(
        BASE_SECONDS,
        80_000,
        5_001,
        req2_seq,
        PUSH_ACK,
        resp1,
    ));
    // Request 2
    bytes.extend(http_client(
        BASE_SECONDS,
        100_000,
        req2_seq,
        resp2_seq,
        PUSH_ACK,
        req2,
    ));
    // Response 2
    bytes.extend(http_server(
        BASE_SECONDS,
        150_000,
        resp2_seq,
        req2_seq + u32::try_from(req2.len()).expect("a bounded request"),
        PUSH_ACK,
        resp2,
    ));
    bytes
}

// ─── Anomaly scenario samples (A3.13 / PCAP-TEST-044..055) ──────────────────
//
// Each sample below exists because one frozen rule (PCAP-SD-005 §5.2) has a
// phenomenon no committed capture showed yet. The bytes state that phenomenon
// and nothing else, so the anomaly a run reports for the sample can only come
// from the rule it was built for; `tests/integration/sample_anomalies.rs` reads
// the files back and holds it to that promise.

/// The receive buffer a window-exhaustion sample advertises, small enough that
/// two ordinary segments fill it (PCAP-RULE-TCP-009, SD-005 §7.9).
const SMALL_WINDOW: u16 = 100;

/// tcp-fast-retransmission: a duplicate-ACK run that the sender answers by
/// re-offering the segment the run was stuck on (§7.4).
pub fn tcp_fast_retransmission() -> Vec<u8> {
    let first = vec![b'A'; 20];
    let second = vec![b'B'; 20];
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &first,
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        40_000,
        true,
        1_021,
        5_001,
        PUSH_ACK,
        &second,
    ));
    // The receiver answers both segments with one acknowledgement and then
    // repeats it three times: the run §7.4 counts has to reach the configured
    // `duplicate_ack_threshold = 3`, and the first of the four is the ordinary
    // answer to the first segment, so only the three that follow are duplicates.
    for step in 0..4 {
        bytes.extend(packet(
            BASE_SECONDS,
            50_000 + step * 10_000,
            false,
            5_001,
            1_021,
            ACK,
            &[],
        ));
    }
    // The sender reacts to the third duplicate by re-offering what was missing.
    bytes.extend(packet(
        BASE_SECONDS,
        100_000,
        true,
        1_021,
        5_001,
        PUSH_ACK,
        &second,
    ));
    bytes
}

/// tcp-out-of-order: a segment that jumps over an open hole, then the segment
/// that closes it (§7.6).
pub fn tcp_out_of_order() -> Vec<u8> {
    let before = vec![b'A'; 20];
    let after = vec![b'C'; 20];
    let missing = vec![b'B'; 20];
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &before,
    ));
    // 1021..1041 never appears before this one, so the hole is open.
    bytes.extend(packet(
        BASE_SECONDS,
        40_000,
        true,
        1_041,
        5_001,
        PUSH_ACK,
        &after,
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        50_000,
        true,
        1_021,
        5_001,
        PUSH_ACK,
        &missing,
    ));
    bytes.extend(packet(BASE_SECONDS, 60_000, false, 5_001, 1_061, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        70_000,
        true,
        1_061,
        5_001,
        FIN_ACK,
        &[],
    ));
    bytes
}

/// tcp-window-full: the receiver advertises 100 bytes and the sender keeps at
/// least that much outstanding (§7.9).
pub fn tcp_window_full() -> Vec<u8> {
    let filled = vec![b'X'; 100];
    let beyond = vec![b'Y'; 20];
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    // The SYN-ACK is where the small buffer is announced.
    bytes.extend(packet_w(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        SMALL_WINDOW,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &filled,
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        40_000,
        true,
        1_101,
        5_001,
        PUSH_ACK,
        &beyond,
    ));
    bytes.extend(packet_w(
        BASE_SECONDS,
        50_000,
        false,
        5_001,
        1_121,
        ACK,
        SMALL_WINDOW,
        &[],
    ));
    bytes
}

/// One query and one answer carrying `rcode`, `delay_micros` after it. The
/// delay is split into the two fields a pcap record header carries, because a
/// `ts_usec` above 999_999 is not a timestamp.
fn dns_answered(rcode: u8, delay_micros: u32) -> Vec<u8> {
    let query = dns_query(0x1234);
    let response = dns_response(0x1234, rcode);
    let mut bytes = global_header();
    bytes.extend(udp_packet(
        BASE_SECONDS,
        0,
        CLIENT,
        SERVER,
        DNS_CLIENT_PORT,
        DNS_SERVER_PORT,
        &query,
    ));
    bytes.extend(udp_packet(
        BASE_SECONDS + delay_micros / 1_000_000,
        delay_micros % 1_000_000,
        SERVER,
        CLIENT,
        DNS_SERVER_PORT,
        DNS_CLIENT_PORT,
        &response,
    ));
    bytes
}

/// dns-servfail: the answer says the server failed to serve (§8.3).
pub fn dns_servfail() -> Vec<u8> {
    dns_answered(2, 50_000)
}

/// dns-refused: the answer says the query was refused (§8.4).
pub fn dns_refused() -> Vec<u8> {
    dns_answered(5, 50_000)
}

/// dns-retry: the same query twice, 500 ms apart, then one answer. The reply
/// stays inside the slow-response budget so only the repeat is a finding
/// (§8.5, §8.6).
pub fn dns_retry() -> Vec<u8> {
    let query = dns_query(0x1234);
    let response = dns_response(0x1234, 0);
    let mut bytes = global_header();
    bytes.extend(udp_packet(
        BASE_SECONDS,
        0,
        CLIENT,
        SERVER,
        DNS_CLIENT_PORT,
        DNS_SERVER_PORT,
        &query,
    ));
    bytes.extend(udp_packet(
        BASE_SECONDS,
        500_000,
        CLIENT,
        SERVER,
        DNS_CLIENT_PORT,
        DNS_SERVER_PORT,
        &query,
    ));
    // The single answer arrives 700 ms after the first query: inside the
    // configured DNS slow-response bound, so the retry rule is the only one
    // with a phenomenon here.
    bytes.extend(udp_packet(
        BASE_SECONDS,
        700_000,
        SERVER,
        CLIENT,
        DNS_SERVER_PORT,
        DNS_CLIENT_PORT,
        &response,
    ));
    bytes
}

/// dns-slow-response: an answer that took 1.5 s, past the 1 s slow budget and
/// inside the 3 s timeout (§8.6).
pub fn dns_slow_response() -> Vec<u8> {
    dns_answered(0, 1_500_000)
}

/// tls-handshake-timeout: a ClientHello that is still unanswered when the
/// observation has run past the handshake budget (§9.2). The closing record is
/// six seconds after the hello, so the wait is measured, not assumed.
pub fn tls_handshake_timeout() -> Vec<u8> {
    let hello = tls_record(22, 0x0301, &tls_client_hello_body(0x0303));
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        30_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &hello,
    ));
    // Nothing answers the hello; the only later record is an acknowledgement.
    bytes.extend(packet(BASE_SECONDS + 6, 0, false, 5_001, 1_101, ACK, &[]));
    bytes
}

/// The request line and host header one HTTP sample sends.
fn http_request(path: &str) -> Vec<u8> {
    let mut request = format!("GET {path} HTTP/1.1\r\n").into_bytes();
    request.extend_from_slice(b"Host: example.com\r\n\r\n");
    request
}

/// http-request-timeout: a request that is never answered, observed past the
/// response budget (§10.1).
pub fn http_request_timeout() -> Vec<u8> {
    let request = http_request("/api/silent");
    let answered = 1_001 + u32::try_from(request.len()).expect("a short request");
    let mut bytes = global_header();
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    bytes.extend(http_client(
        BASE_SECONDS,
        30_000,
        1_001,
        5_001,
        PUSH_ACK,
        &request,
    ));
    // The server acknowledges the request and then produces nothing for six
    // seconds, which is past the five second response budget.
    bytes.extend(http_server(BASE_SECONDS + 6, 0, 5_001, answered, ACK, &[]));
    bytes
}

/// http-unmatched-response: a response with no request and no handshake in the
/// file, the shape §10.3 reserves for a one-sided capture.
pub fn http_unmatched_response() -> Vec<u8> {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    let mut bytes = global_header();
    bytes.extend(http_server(
        BASE_SECONDS,
        0,
        5_001,
        1_001,
        PUSH_ACK,
        response,
    ));
    bytes
}

/// http-client-error: a 404 answered promptly (§10.4).
pub fn http_client_error() -> Vec<u8> {
    let request = http_request("/missing");
    let response = b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\nnope";
    let mut bytes = global_header();
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    bytes.extend(http_client(
        BASE_SECONDS,
        30_000,
        1_001,
        5_001,
        PUSH_ACK,
        &request,
    ));
    let answered = 1_001 + u32::try_from(request.len()).expect("a short request");
    bytes.extend(http_server(
        BASE_SECONDS,
        90_000,
        5_001,
        answered,
        PUSH_ACK,
        response,
    ));
    bytes
}

/// http-slow-over-budget: an answer that took 2.5 s, past the 2 s slow budget
/// and inside the 5 s timeout, the case `http-slow-response.pcap` (500 ms)
/// cannot show (§10.6).
pub fn http_slow_over_budget() -> Vec<u8> {
    let request = http_request("/slow/over");
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
    let mut bytes = global_header();
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    bytes.extend(http_client(
        BASE_SECONDS,
        30_000,
        1_001,
        5_001,
        PUSH_ACK,
        &request,
    ));
    let answered = 1_001 + u32::try_from(request.len()).expect("a short request");
    bytes.extend(http_server(
        BASE_SECONDS + 2,
        530_000,
        5_001,
        answered,
        PUSH_ACK,
        response,
    ));
    bytes
}

// ─── A6 acceptance fixtures (PCAP-TEST-056..058, SD-014 §4.3 leftovers) ──────

/// pcapng section header block: little-endian, section length left unknown.
pub fn pcapng_section_header() -> Vec<u8> {
    let mut block = Vec::with_capacity(28);
    block.extend_from_slice(&0x0a0d_0d0au32.to_le_bytes());
    block.extend_from_slice(&28u32.to_le_bytes());
    block.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes()); // byte-order magic
    block.extend_from_slice(&1u16.to_le_bytes()); // major
    block.extend_from_slice(&0u16.to_le_bytes()); // minor
    block.extend_from_slice(&(-1i64).to_le_bytes()); // the section has no stated end
    block.extend_from_slice(&28u32.to_le_bytes());
    block
}

/// pcapng interface description block: Ethernet, timestamps resolved to 10^-6 s.
fn pcapng_interface_description() -> Vec<u8> {
    let mut block = Vec::with_capacity(32);
    block.extend_from_slice(&1u32.to_le_bytes()); // block type: IDB
    block.extend_from_slice(&32u32.to_le_bytes());
    block.extend_from_slice(&1u16.to_le_bytes()); // link type: Ethernet
    block.extend_from_slice(&0u16.to_le_bytes()); // reserved
    block.extend_from_slice(&262_144u32.to_le_bytes()); // snap length
                                                        // if_tsresol (code 9) set to 10^-6 s, so packet blocks carry microseconds
                                                        // just like the classic format does.
    block.extend_from_slice(&9u16.to_le_bytes());
    block.extend_from_slice(&1u16.to_le_bytes());
    block.push(0x86); // highest bit set: the rest is a power of ten
    block.extend_from_slice(&[0, 0, 0]); // pad the one-byte value to four
    block.extend_from_slice(&0u16.to_le_bytes()); // opt_endofopt
    block.extend_from_slice(&0u16.to_le_bytes());
    block.extend_from_slice(&32u32.to_le_bytes());
    block
}

/// pcapng enhanced packet block carrying `frame` at the given wall-clock time.
pub fn pcapng_packet(seconds: u32, micros: u32, frame: &[u8]) -> Vec<u8> {
    let stamp = u64::from(seconds) * 1_000_000 + u64::from(micros);
    let body = frame.len();
    let padded = (body + 3) & !3;
    let total = 32 + padded;
    let mut block = Vec::with_capacity(total);
    block.extend_from_slice(&6u32.to_le_bytes()); // block type: EPB
    block.extend_from_slice(&(total as u32).to_le_bytes());
    block.extend_from_slice(&0u32.to_le_bytes()); // interface id
    block.extend_from_slice(&((stamp >> 32) as u32).to_le_bytes());
    block.extend_from_slice(&(stamp as u32).to_le_bytes());
    block.extend_from_slice(&(body as u32).to_le_bytes());
    block.extend_from_slice(&(body as u32).to_le_bytes());
    block.extend_from_slice(frame);
    // Pad to the four-byte boundary, then the trailing length closes the block
    // at exactly the total the header declared.
    block.resize(total - 4, 0);
    block.extend_from_slice(&(total as u32).to_le_bytes());
    block
}

/// The second/microsecond pair a classic record header starts with.
pub fn record_stamp(bytes: &[u8], offset: usize) -> Option<(u32, u32)> {
    let seconds = u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?);
    let micros = u32::from_le_bytes(bytes.get(offset + 4..offset + 8)?.try_into().ok()?);
    Some((seconds, micros))
}

/// mixed-protocol: one TCP/HTTP conversation and one UDP/DNS conversation in
/// the same file — the shape PCAP-TEST-056 exists to prove (SD-014 017).
pub fn mixed_protocol() -> Vec<u8> {
    let request = http_request("/mixed");
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let answered = 1_001 + u32::try_from(request.len()).expect("a short request");
    let served = 5_001 + u32::try_from(response.len()).expect("a short response");
    let mut bytes = global_header();
    // The HTTP conversation opens, answers and closes.
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    bytes.extend(http_client(
        BASE_SECONDS,
        30_000,
        1_001,
        5_001,
        PUSH_ACK,
        &request,
    ));
    bytes.extend(http_server(
        BASE_SECONDS,
        40_000,
        5_001,
        answered,
        PUSH_ACK,
        response,
    ));
    bytes.extend(http_client(
        BASE_SECONDS,
        50_000,
        answered,
        served,
        FIN_ACK,
        &[],
    ));
    bytes.extend(http_server(
        BASE_SECONDS,
        60_000,
        served,
        answered + 1,
        FIN_ACK,
        &[],
    ));
    // The DNS conversation runs on UDP while the TCP one winds down.
    bytes.extend(udp_packet(
        BASE_SECONDS + 1,
        0,
        CLIENT,
        SERVER,
        DNS_CLIENT_PORT,
        DNS_SERVER_PORT,
        &dns_query(0x3101),
    ));
    bytes.extend(udp_packet(
        BASE_SECONDS + 1,
        5_000,
        SERVER,
        CLIENT,
        DNS_SERVER_PORT,
        DNS_CLIENT_PORT,
        &dns_response(0x3101, 0),
    ));
    bytes
}

/// high-flow-count: eight short TCP conversations, one server address each —
/// the shape PCAP-TEST-057 exists to prove (SD-014 022).
pub fn high_flow_count() -> Vec<u8> {
    let request = vec![b'G'; 20];
    let response = vec![b'R'; 10];
    let mut bytes = global_header();
    for index in 0..8u32 {
        // One server address per conversation, so eight unique five-tuples
        // without inventing an address pool the engine would have to reason about.
        let server_ip = [10, 0, 0, index as u8 + 2];
        let at = BASE_SECONDS + index;
        let client_first = 1_000 + index * 100;
        let server_first = 5_000 + index * 100;
        // The FIN starts where the data stopped: the request occupies the
        // sequence one past the SYN through its payload length.
        let client_last = client_first + 1 + request.len() as u32;
        let server_last = server_first + 1 + response.len() as u32;
        bytes.extend(tcp_packet(
            at,
            0,
            CLIENT,
            server_ip,
            CLIENT_PORT,
            SERVER_PORT,
            client_first,
            0,
            SYN,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            10_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            server_first,
            client_first + 1,
            SYN_ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            20_000,
            CLIENT,
            server_ip,
            CLIENT_PORT,
            SERVER_PORT,
            client_first + 1,
            server_first + 1,
            ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            30_000,
            CLIENT,
            server_ip,
            CLIENT_PORT,
            SERVER_PORT,
            client_first + 1,
            server_first + 1,
            PUSH_ACK,
            &request,
        ));
        bytes.extend(tcp_packet(
            at,
            40_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            server_first + 1,
            client_last,
            PUSH_ACK,
            &response,
        ));
        bytes.extend(tcp_packet(
            at,
            50_000,
            CLIENT,
            server_ip,
            CLIENT_PORT,
            SERVER_PORT,
            client_last,
            server_last,
            FIN_ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            60_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            server_last,
            client_last + 1,
            FIN_ACK,
            &[],
        ));
    }
    bytes
}

/// The classic-pcap twin of `large_pcapng`, kept so the two containers can be
/// compared frame for frame: the change under test is the format, not the traffic.
fn large_classic() -> Vec<u8> {
    let request = http_request("/bulk");
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let answered = 1_001 + u32::try_from(request.len()).expect("a short request");
    let served = 5_001 + u32::try_from(response.len()).expect("a short response");
    let mut bytes = global_header();
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    for round in 0..50u32 {
        let at = BASE_SECONDS + round * 2;
        // Each round advances both sequence spaces by what it sent, so the
        // conversation is a long steady transfer rather than one repeated segment.
        let client_seq = 1_001 + round * request.len() as u32;
        let server_seq = 5_001 + round * response.len() as u32;
        bytes.extend(http_client(
            at,
            0,
            client_seq,
            5_001 + (round + 1) * response.len() as u32,
            PUSH_ACK,
            &request,
        ));
        bytes.extend(http_server(
            at,
            100_000,
            server_seq,
            client_seq + request.len() as u32,
            PUSH_ACK,
            response,
        ));
    }
    bytes.extend(http_client(
        BASE_SECONDS + 100,
        0,
        answered,
        served,
        FIN_ACK,
        &[],
    ));
    bytes.extend(http_server(
        BASE_SECONDS + 100,
        10_000,
        served,
        answered + 1,
        FIN_ACK,
        &[],
    ));
    bytes
}

/// large-capture: the same 105 records the classic twin holds, written as
/// pcapng — the shape PCAP-TEST-058 exists to prove (SD-014 021, in the
/// small-on-disk form DR-025 chose; bench-scale datasets are generated at run
/// time, never committed).
pub fn large_pcapng() -> Vec<u8> {
    let classic = large_classic();
    let mut bytes = pcapng_section_header();
    bytes.extend(pcapng_interface_description());
    let mut offset = 24;
    while offset < classic.len() {
        let (seconds, micros) = record_stamp(&classic, offset).expect("a classic record header");
        let stored = stored_length(&classic, offset).expect("a stored length");
        bytes.extend(pcapng_packet(
            seconds,
            micros,
            &classic[offset + 16..offset + 16 + stored],
        ));
        offset += 16 + stored;
    }
    bytes
}

// ─── A6 diagnostic scenario generators (REQ-006 §12.1 combos) ────────────────
//
// These three stay unmanifested on purpose: the diagnostic scenario tests
// drive them as synthesised bytes, the way the A3/A4 scenario targets do, and
// the committed manifest list only carries the SD-014 §4.3 samples.

/// REQ-006 §12.1-4: two DNS queries, no answers, the client side alone.
pub fn dns_one_way() -> Vec<u8> {
    let query = dns_query(0x4001);
    let mut bytes = global_header();
    bytes.extend(udp_packet(
        BASE_SECONDS,
        0,
        CLIENT,
        SERVER,
        DNS_CLIENT_PORT,
        DNS_SERVER_PORT,
        &query,
    ));
    // The retry repeats the identical message after three seconds and still
    // nothing answers, which is the shape the one-sided capture shows.
    bytes.extend(udp_packet(
        BASE_SECONDS + 3,
        0,
        CLIENT,
        SERVER,
        DNS_CLIENT_PORT,
        DNS_SERVER_PORT,
        &query,
    ));
    bytes
}

/// REQ-006 §12.1-8: a capture that opens inside an already running session,
/// so the first frame is data with both sequence spaces already in flight.
pub fn mid_session_start() -> Vec<u8> {
    let request = vec![b'G'; 40];
    let response = vec![b'R'; 20];
    let mut bytes = global_header();
    // No handshake: the sequence numbers start wherever the session had got to.
    bytes.extend(packet(
        BASE_SECONDS,
        0,
        true,
        5_000,
        7_000,
        PUSH_ACK,
        &request,
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        7_000,
        5_040,
        PUSH_ACK,
        &response,
    ));
    bytes.extend(packet(
        BASE_SECONDS,
        20_000,
        true,
        5_040,
        7_020,
        FIN_ACK,
        &[],
    ));
    bytes
}

/// REQ-006 §12.1-6: a handshake that completes, then retransmissions riding a
/// path whose answers take hundreds of milliseconds.
pub fn retrans_with_high_rtt() -> Vec<u8> {
    let request = vec![b'G'; 40];
    let response = vec![b'R'; 20];
    let mut bytes = global_header();
    // The handshake itself is slow: 300 ms before the SYN/ACK comes back.
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        300_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 310_000, true, 1_001, 5_001, ACK, &[]));
    // The request goes out and then repeats; the answer takes 400 ms and
    // repeats the same way, so both directions retransmit over a slow path.
    bytes.extend(packet(
        BASE_SECONDS,
        320_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &request,
    ));
    bytes.extend(packet(
        BASE_SECONDS + 1,
        720_000,
        true,
        1_001,
        5_001,
        PUSH_ACK,
        &request,
    ));
    bytes.extend(packet(
        BASE_SECONDS + 2,
        120_000,
        false,
        5_001,
        1_041,
        PUSH_ACK,
        &response,
    ));
    bytes.extend(packet(
        BASE_SECONDS + 3,
        520_000,
        false,
        5_001,
        1_041,
        PUSH_ACK,
        &response,
    ));
    bytes.extend(packet(
        BASE_SECONDS + 4,
        120_000,
        true,
        1_041,
        5_021,
        ACK,
        &[],
    ));
    bytes.extend(packet(
        BASE_SECONDS + 4,
        130_000,
        true,
        1_041,
        5_021,
        FIN_ACK,
        &[],
    ));
    bytes
}

// ─── PCAP-BENCH datasets (A6.5, PCAP-SD-012 §15.1) ─────────────────────────────
//
// The ten datasets the benchmarks measure, parameterised by size and generated
// on demand (DR-025: staged at bench time, never committed — a benchmark
// corpus is not a fixture set). Every conversation lands on its own
// five-tuple, so N conversations are N distinct flows.

/// The varying half of a bench conversation's five-tuple: the server address
/// walks the documentation space and the client port walks the ephemeral
/// range in even steps, so distinct indices never share a flow.
fn bench_server_and_port(index: u32) -> ([u8; 4], u16) {
    (
        [10, 0, 0, (2 + index % 250) as u8],
        1_000 + (index % 30_000) as u16 * 2,
    )
}

/// PCAP-BENCH-001: small TCP traffic — complete conversations, one flow each.
pub fn bench_small_tcp(conversations: u32) -> Vec<u8> {
    let request = vec![b'G'; 40];
    let response = vec![b'R'; 20];
    let mut bytes = global_header();
    for index in 0..conversations {
        let (server_ip, client_port) = bench_server_and_port(index);
        let at = BASE_SECONDS + index;
        let client_last = 1_001 + request.len() as u32;
        let server_last = 5_001 + response.len() as u32;
        bytes.extend(tcp_packet(
            at,
            0,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_000,
            0,
            SYN,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            10_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            client_port,
            5_000,
            1_001,
            SYN_ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            20_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_001,
            5_001,
            ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            30_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_001,
            5_001,
            PUSH_ACK,
            &request,
        ));
        bytes.extend(tcp_packet(
            at,
            40_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            client_port,
            5_001,
            client_last,
            PUSH_ACK,
            &response,
        ));
        bytes.extend(tcp_packet(
            at,
            50_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            client_last,
            server_last,
            FIN_ACK,
            &[],
        ));
    }
    bytes
}

/// PCAP-BENCH-002: many short TCP connections — open, one small push, close.
pub fn bench_short_connections(connections: u32) -> Vec<u8> {
    let mut bytes = global_header();
    for index in 0..connections {
        let (server_ip, client_port) = bench_server_and_port(index);
        let at = BASE_SECONDS + index / 10;
        let micros = (index % 10) * 100_000;
        bytes.extend(tcp_packet(
            at,
            micros,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_000,
            0,
            SYN,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 5_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            client_port,
            5_000,
            1_001,
            SYN_ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 10_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_001,
            5_001,
            ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 15_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_001,
            5_001,
            PUSH_ACK,
            b"hi",
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 20_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            client_port,
            5_001,
            1_003,
            ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 25_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_003,
            5_001,
            FIN_ACK,
            &[],
        ));
    }
    bytes
}

/// PCAP-BENCH-003: one long-lived connection carrying sustained two-way traffic.
pub fn bench_long_lived_flow(rounds: u32) -> Vec<u8> {
    let payload = vec![b'x'; 100];
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    let mut client_seq = 1_001u32;
    let mut server_seq = 5_001u32;
    for round in 0..rounds {
        let at = BASE_SECONDS + 1 + round / 1_000;
        let micros = (round % 1_000) * 1_000;
        bytes.extend(packet(
            at, micros, true, client_seq, server_seq, PUSH_ACK, &payload,
        ));
        client_seq += payload.len() as u32;
        bytes.extend(packet(
            at,
            micros + 500,
            false,
            server_seq,
            client_seq,
            PUSH_ACK,
            &payload,
        ));
        server_seq += payload.len() as u32;
    }
    bytes
}

/// PCAP-BENCH-004: DNS at high request concurrency — one transaction per
/// ephemeral port, answered in order.
pub fn bench_dns_flood(queries: u32) -> Vec<u8> {
    let mut bytes = global_header();
    for index in 0..queries {
        let id = (index % 65_535) as u16 + 1;
        let client_port = 40_000 + (index % 20_000) as u16;
        let at = BASE_SECONDS + index / 1_000;
        let micros = (index % 1_000) * 1_000;
        bytes.extend(udp_packet(
            at,
            micros,
            CLIENT,
            SERVER,
            client_port,
            DNS_SERVER_PORT,
            &dns_query(id),
        ));
        bytes.extend(udp_packet(
            at,
            micros + 500,
            SERVER,
            CLIENT,
            DNS_SERVER_PORT,
            client_port,
            &dns_response(id, 0),
        ));
    }
    bytes
}

/// PCAP-BENCH-005: dense TLS handshakes — one short handshake per flow.
pub fn bench_tls_handshakes(handshakes: u32) -> Vec<u8> {
    let client_hello = tls_record(22, 0x0301, &tls_client_hello_body(0x0303));
    let server_hello = tls_record(22, 0x0303, &tls_server_hello_body(0x0303));
    let mut bytes = global_header();
    for index in 0..handshakes {
        let (server_ip, client_port) = bench_server_and_port(index);
        let at = BASE_SECONDS + index / 5;
        let micros = (index % 5) * 200_000;
        bytes.extend(tcp_packet(
            at,
            micros,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_000,
            0,
            SYN,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 10_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            client_port,
            5_000,
            1_001,
            SYN_ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 20_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_001,
            5_001,
            ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 30_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_001,
            5_001,
            PUSH_ACK,
            &client_hello,
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 80_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            client_port,
            5_001,
            1_001 + client_hello.len() as u32,
            PUSH_ACK,
            &server_hello,
        ));
    }
    bytes
}

/// PCAP-BENCH-006: dense HTTP exchanges over one keep-alive connection.
pub fn bench_http_dense(exchanges: u32) -> Vec<u8> {
    let request = http_request("/api/data");
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
    let mut bytes = global_header();
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    let mut client_seq = 1_001u32;
    let mut server_seq = 5_001u32;
    for round in 0..exchanges {
        let at = BASE_SECONDS + 1 + round / 1_000;
        let micros = (round % 1_000) * 1_000;
        bytes.extend(http_client(
            at, micros, client_seq, server_seq, PUSH_ACK, &request,
        ));
        client_seq += request.len() as u32;
        bytes.extend(http_server(
            at,
            micros + 10_000,
            server_seq,
            client_seq,
            PUSH_ACK,
            response,
        ));
        server_seq += response.len() as u32;
    }
    bytes
}

/// PCAP-BENCH-007: TCP retransmissions and zero-window stretches on one
/// connection — the anomaly window the detection rates are read against.
pub fn bench_retransmission_window(rounds: u32) -> Vec<u8> {
    let payload = vec![b'p'; 40];
    let mut bytes = global_header();
    bytes.extend(packet(BASE_SECONDS, 0, true, 1_000, 0, SYN, &[]));
    bytes.extend(packet(
        BASE_SECONDS,
        10_000,
        false,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(packet(BASE_SECONDS, 20_000, true, 1_001, 5_001, ACK, &[]));
    let mut client_seq = 1_001u32;
    let server_seq = 5_001u32;
    for round in 0..rounds {
        let at = BASE_SECONDS + 1 + round;
        // The segment and the retransmission that follows it.
        bytes.extend(packet(
            at, 0, true, client_seq, server_seq, PUSH_ACK, &payload,
        ));
        bytes.extend(packet(
            at, 10_000, true, client_seq, server_seq, PUSH_ACK, &payload,
        ));
        // The peer acknowledges and shuts its receive window for a while.
        bytes.extend(packet_w(
            at,
            20_000,
            false,
            server_seq,
            client_seq + payload.len() as u32,
            ACK,
            0,
            &[],
        ));
        bytes.extend(packet_w(
            at,
            120_000,
            false,
            server_seq,
            client_seq + payload.len() as u32,
            ACK,
            32_768,
            &[],
        ));
        client_seq += payload.len() as u32;
    }
    bytes
}

/// PCAP-BENCH-008: large mixed-protocol traffic — TCP conversations, DNS
/// transactions and keep-alive HTTP, interleaved.
pub fn bench_mixed_large(cycles: u32) -> Vec<u8> {
    let request = vec![b'G'; 40];
    let response = vec![b'R'; 20];
    let http_request = http_request("/api/item");
    let http_response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
    let mut bytes = global_header();
    // The HTTP connection the cycles share (keep-alive).
    bytes.extend(http_client(BASE_SECONDS, 0, 1_000, 0, SYN, &[]));
    bytes.extend(http_server(
        BASE_SECONDS,
        10_000,
        5_000,
        1_001,
        SYN_ACK,
        &[],
    ));
    bytes.extend(http_client(BASE_SECONDS, 20_000, 1_001, 5_001, ACK, &[]));
    let mut http_client_seq = 1_001u32;
    let mut http_server_seq = 5_001u32;
    for cycle in 0..cycles {
        let (server_ip, client_port) = bench_server_and_port(cycle);
        let dns_port = 40_000 + (cycle % 20_000) as u16;
        let at = BASE_SECONDS + 1 + cycle;
        // One TCP conversation on its own five-tuple.
        let client_last = 1_001 + request.len() as u32;
        let server_last = 5_001 + response.len() as u32;
        bytes.extend(tcp_packet(
            at,
            0,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_000,
            0,
            SYN,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            10_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            client_port,
            5_000,
            1_001,
            SYN_ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            20_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_001,
            5_001,
            ACK,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            30_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_001,
            5_001,
            PUSH_ACK,
            &request,
        ));
        bytes.extend(tcp_packet(
            at,
            40_000,
            server_ip,
            CLIENT,
            SERVER_PORT,
            client_port,
            5_001,
            client_last,
            PUSH_ACK,
            &response,
        ));
        bytes.extend(tcp_packet(
            at,
            50_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            client_last,
            server_last,
            FIN_ACK,
            &[],
        ));
        // One DNS transaction on its own ephemeral port.
        let id = (cycle % 65_535) as u16 + 1;
        bytes.extend(udp_packet(
            at,
            300_000,
            CLIENT,
            SERVER,
            dns_port,
            DNS_SERVER_PORT,
            &dns_query(id),
        ));
        bytes.extend(udp_packet(
            at,
            350_000,
            SERVER,
            CLIENT,
            DNS_SERVER_PORT,
            dns_port,
            &dns_response(id, 0),
        ));
        // One HTTP exchange on the keep-alive connection.
        bytes.extend(http_client(
            at,
            600_000,
            http_client_seq,
            http_server_seq,
            PUSH_ACK,
            &http_request,
        ));
        http_client_seq += http_request.len() as u32;
        bytes.extend(http_server(
            at,
            700_000,
            http_server_seq,
            http_client_seq,
            PUSH_ACK,
            http_response,
        ));
        http_server_seq += http_response.len() as u32;
    }
    bytes
}

/// PCAP-BENCH-009: one-way traffic — attempts whose answers the capture
/// never saw, on their own five-tuples.
pub fn bench_one_way(attempts: u32) -> Vec<u8> {
    let mut bytes = global_header();
    for index in 0..attempts {
        let (server_ip, client_port) = bench_server_and_port(index);
        let at = BASE_SECONDS + index / 8;
        let micros = (index % 8) * 100_000;
        bytes.extend(tcp_packet(
            at,
            micros,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_000,
            0,
            SYN,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 50_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_001,
            0,
            PUSH_ACK,
            b"GET / HTTP/1.1\r\n\r\n",
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 100_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_019,
            0,
            FIN_ACK,
            &[],
        ));
    }
    bytes
}

/// PCAP-BENCH-010: high anomaly and state cardinality — many flows, each
/// repeating its handshake and pushing an unanswered segment.
pub fn bench_high_cardinality(flows: u32) -> Vec<u8> {
    let mut bytes = global_header();
    for index in 0..flows {
        let (server_ip, client_port) = bench_server_and_port(index);
        let at = BASE_SECONDS + index / 8;
        let micros = (index % 8) * 100_000;
        bytes.extend(tcp_packet(
            at,
            micros,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_000,
            0,
            SYN,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 50_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_000,
            0,
            SYN,
            &[],
        ));
        bytes.extend(tcp_packet(
            at,
            micros + 100_000,
            CLIENT,
            server_ip,
            client_port,
            SERVER_PORT,
            1_001,
            0,
            PUSH_ACK,
            b"q",
        ));
    }
    bytes
}

/// Every committed sample, in the order `sample.yaml` lists them.
pub fn fixtures() -> Vec<Fixture> {
    vec![
        Fixture {
            id: "tcp-basic-001",
            file: "tcp-basic.pcap",
            bytes: basic_tcp(),
        },
        Fixture {
            id: "tcp-truncated-001",
            file: "tcp-truncated.pcap",
            bytes: truncated_tcp(),
        },
        Fixture {
            id: "malformed-container-001",
            file: "malformed.pcap",
            bytes: malformed(),
        },
        Fixture {
            id: "empty-capture-001",
            file: "empty.pcap",
            bytes: empty(),
        },
        Fixture {
            id: "tcp-handshake-001",
            file: "tcp-handshake.pcap",
            bytes: handshake(),
        },
        Fixture {
            id: "tcp-failed-handshake-001",
            file: "tcp-failed-handshake.pcap",
            bytes: failed_handshake(),
        },
        Fixture {
            id: "tcp-retransmission-001",
            file: "tcp-retransmission.pcap",
            bytes: retransmission(),
        },
        Fixture {
            id: "tcp-duplicate-ack-001",
            file: "tcp-duplicate-ack.pcap",
            bytes: duplicate_ack(),
        },
        Fixture {
            id: "tcp-zero-window-001",
            file: "tcp-zero-window.pcap",
            bytes: zero_window(),
        },
        Fixture {
            id: "tcp-reset-001",
            file: "tcp-reset.pcap",
            bytes: reset(),
        },
        Fixture {
            id: "tcp-one-way-001",
            file: "tcp-one-way.pcap",
            bytes: one_way(),
        },
        // ─── A2 exchange samples (PCAP-TEST-033..043) ─────────────────────────
        Fixture {
            id: "dns-normal-001",
            file: "dns-normal.pcap",
            bytes: dns_normal(),
        },
        Fixture {
            id: "dns-nxdomain-001",
            file: "dns-nxdomain.pcap",
            bytes: dns_nxdomain(),
        },
        Fixture {
            id: "dns-timeout-001",
            file: "dns-timeout.pcap",
            bytes: dns_timeout(),
        },
        Fixture {
            id: "tls-handshake-001",
            file: "tls-handshake-exchange.pcap",
            bytes: tls_handshake_exchange(),
        },
        Fixture {
            id: "tls-alert-001",
            file: "tls-alert.pcap",
            bytes: tls_alert(),
        },
        Fixture {
            id: "tls-incomplete-001",
            file: "tls-incomplete.pcap",
            bytes: tls_incomplete(),
        },
        Fixture {
            id: "tls13-encrypted-001",
            file: "encrypted-tls13.pcap",
            bytes: tls13_encrypted(),
        },
        Fixture {
            id: "http-normal-001",
            file: "http-normal.pcap",
            bytes: http_normal_exchange(),
        },
        Fixture {
            id: "http-error-001",
            file: "http-error.pcap",
            bytes: http_error_exchange(),
        },
        Fixture {
            id: "http-slow-response-001",
            file: "http-slow-response.pcap",
            bytes: http_slow_response(),
        },
        Fixture {
            id: "http-keepalive-001",
            file: "http-keepalive.pcap",
            bytes: http_keepalive(),
        },
        // ─── A3 anomaly scenario samples (PCAP-TEST-044..055) ────────────────
        Fixture {
            id: "tcp-fast-retransmission-001",
            file: "tcp-fast-retransmission.pcap",
            bytes: tcp_fast_retransmission(),
        },
        Fixture {
            id: "tcp-out-of-order-001",
            file: "tcp-out-of-order.pcap",
            bytes: tcp_out_of_order(),
        },
        Fixture {
            id: "tcp-window-full-001",
            file: "tcp-window-full.pcap",
            bytes: tcp_window_full(),
        },
        Fixture {
            id: "dns-servfail-001",
            file: "dns-servfail.pcap",
            bytes: dns_servfail(),
        },
        Fixture {
            id: "dns-refused-001",
            file: "dns-refused.pcap",
            bytes: dns_refused(),
        },
        Fixture {
            id: "dns-retry-001",
            file: "dns-retry.pcap",
            bytes: dns_retry(),
        },
        Fixture {
            id: "dns-slow-response-001",
            file: "dns-slow-response.pcap",
            bytes: dns_slow_response(),
        },
        Fixture {
            id: "tls-handshake-timeout-001",
            file: "tls-handshake-timeout.pcap",
            bytes: tls_handshake_timeout(),
        },
        Fixture {
            id: "http-request-timeout-001",
            file: "http-request-timeout.pcap",
            bytes: http_request_timeout(),
        },
        Fixture {
            id: "http-unmatched-response-001",
            file: "http-unmatched-response.pcap",
            bytes: http_unmatched_response(),
        },
        Fixture {
            id: "http-client-error-001",
            file: "http-client-error.pcap",
            bytes: http_client_error(),
        },
        Fixture {
            id: "http-slow-over-budget-001",
            file: "http-slow-over-budget.pcap",
            bytes: http_slow_over_budget(),
        },
        // ─── A6 acceptance samples (PCAP-TEST-056..058) ──────────────────────
        Fixture {
            id: "mixed-protocol-001",
            file: "mixed-protocol.pcap",
            bytes: mixed_protocol(),
        },
        Fixture {
            id: "high-flow-count-001",
            file: "high-flow-count.pcap",
            bytes: high_flow_count(),
        },
        Fixture {
            id: "large-capture-001",
            file: "large-capture.pcapng",
            bytes: large_pcapng(),
        },
    ]
}

/// Writes every sample into `directory`, which the caller created.
pub fn write_into(directory: &std::path::Path) -> Vec<Fixture> {
    fixtures()
        .into_iter()
        .inspect(|fixture| {
            let path = directory.join(fixture.file);
            std::fs::write(&path, &fixture.bytes)
                .unwrap_or_else(|failure| panic!("write {}: {failure}", path.display()));
        })
        .collect()
}

/// Where the committed samples and their metadata live.
///
/// Every crate under `crates/` is two directories below the repository root, so
/// one hop resolves the samples for any test target that includes this file.
pub fn directory() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("a crate sits inside crates/")
        .join("tests")
        .join("fixtures")
}

/// True when the file opens with a container signature the project recognises.
pub fn known_signature(bytes: &[u8]) -> bool {
    let Some(head) = bytes.get(..4) else {
        return false;
    };
    // pcap in either byte order, and the pcapng block-start pattern.
    matches!(
        head,
        [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0xc3, 0xd4] | [0x0a, 0x0d, 0x0d, 0x0a]
    )
}

/// Length stored for the record whose 16-byte header starts at `offset`.
///
/// The pcap record header is `ts_sec`, `ts_usec`, `incl_len`, `orig_len`, so the
/// two lengths sit at +8 and +12 - reading the first four bytes instead yields a
/// timestamp, which is a mistake worth making impossible.
pub fn stored_length(bytes: &[u8], offset: usize) -> Option<usize> {
    let head: [u8; 4] = bytes.get(offset + 8..offset + 12)?.try_into().ok()?;
    Some(u32::from_le_bytes(head) as usize)
}

/// Length the frame had on the wire, next to the stored one.
pub fn original_length(bytes: &[u8], offset: usize) -> Option<usize> {
    let head: [u8; 4] = bytes.get(offset + 12..offset + 16)?.try_into().ok()?;
    Some(u32::from_le_bytes(head) as usize)
}

/// The frame of the record starting at `offset`, when the file stores it whole.
pub fn frame(bytes: &[u8], offset: usize) -> Option<&[u8]> {
    let stored = stored_length(bytes, offset)?;
    let end = offset.checked_add(16)?.checked_add(stored)?;
    bytes.get(offset + 16..end)
}

/// Every complete frame of a container, and whether a record was cut short.
pub fn scan(bytes: &[u8]) -> (Vec<Vec<u8>>, bool) {
    if !known_signature(bytes) {
        return (Vec::new(), false);
    }
    // The pcapng section pattern takes the block walk; the classic format
    // keeps its global header and record list.
    if bytes.get(..4) == Some(&[0x0a, 0x0d, 0x0d, 0x0a][..]) {
        return scan_pcapng(bytes);
    }
    let mut frames = Vec::new();
    // 24 bytes of global header precede the first record.
    let mut offset = 24;
    while offset < bytes.len() {
        let Some(stored) = stored_length(bytes, offset) else {
            return (frames, true);
        };
        let Some(frame) = frame(bytes, offset) else {
            return (frames, true);
        };
        frames.push(frame.to_vec());
        offset += 16 + stored;
    }
    (frames, false)
}

/// Walks pcapng blocks and returns the frame of every enhanced packet block.
///
/// A block whose stated length would cross the file, or whose trailing length
/// does not repeat the header's, ends the walk with the truncation flag set —
/// the same honesty the classic scanner reports for a cut record.
fn scan_pcapng(bytes: &[u8]) -> (Vec<Vec<u8>>, bool) {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let Some(head) = bytes.get(offset..offset + 8) else {
            return (frames, true);
        };
        let total = u32::from_le_bytes(head[4..8].try_into().expect("four bytes")) as usize;
        if total < 12 || offset + total > bytes.len() {
            return (frames, true);
        }
        let block = &bytes[offset..offset + total];
        let trailing =
            u32::from_le_bytes(block[total - 4..].try_into().expect("four bytes")) as usize;
        if trailing != total {
            return (frames, true);
        }
        let kind = u32::from_le_bytes(block[..4].try_into().expect("four bytes"));
        if kind == 6 {
            // EPB: interface(4) + timestamps(8) + captured(4) + original(4)
            // before the payload, which is padded out to four bytes.
            let captured =
                u32::from_le_bytes(block[20..24].try_into().expect("four bytes")) as usize;
            let original =
                u32::from_le_bytes(block[24..28].try_into().expect("four bytes")) as usize;
            let data = &block[28..];
            if captured > original || captured > data.len() {
                return (frames, true);
            }
            frames.push(data[..captured].to_vec());
        }
        offset += total;
    }
    (frames, false)
}

/// RFC 1071 one's-complement checksum.
pub fn inet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, tail) = data.as_chunks::<2>();
    for pair in pairs {
        sum += u16::from_be_bytes(*pair) as u32;
    }
    if let Some(&tail) = tail.first() {
        sum += u32::from(tail) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Lower-case hex SHA-256, so `sample.yaml` can be verified without a dependency.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const ROUND: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = bytes.to_vec();
    let bits = (bytes.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bits.to_be_bytes());
    // The padding above leaves nothing over, and saying so keeps a padding bug
    // from turning into a silently skipped tail.
    let (blocks, remainder) = message.as_chunks::<64>();
    debug_assert!(remainder.is_empty(), "SHA-256 padding leaves a tail");
    for block in blocks {
        let mut word = [0u32; 64];
        for index in 0..16 {
            word[index] = u32::from_be_bytes([
                block[index * 4],
                block[index * 4 + 1],
                block[index * 4 + 2],
                block[index * 4 + 3],
            ]);
        }
        for index in 16..64 {
            let s0 = word[index - 15].rotate_right(7)
                ^ word[index - 15].rotate_right(18)
                ^ (word[index - 15] >> 3);
            let s1 = word[index - 2].rotate_right(17)
                ^ word[index - 2].rotate_right(19)
                ^ (word[index - 2] >> 10);
            word[index] = word[index - 16]
                .wrapping_add(s0)
                .wrapping_add(word[index - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        let (mut e, mut f, mut g, mut h) = (state[4], state[5], state[6], state[7]);
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let first = h
                .wrapping_add(s1)
                .wrapping_add(choose)
                .wrapping_add(ROUND[index])
                .wrapping_add(word[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let second = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(first);
            d = c;
            c = b;
            b = a;
            a = first.wrapping_add(second);
        }
        for (slot, value) in [a, b, c, d, e, f, g, h].into_iter().zip(state.iter_mut()) {
            *value = value.wrapping_add(slot);
        }
    }
    state
        .iter()
        .map(|word| format!("{word:08x}"))
        .collect::<String>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_published_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // A two-block message exercises the padding path as well.
        assert_eq!(
            sha256_hex(&[b'a'; 100]),
            "2816597888e4a0d3a36b82b83316ab32680eb8f00f8cd3b904d681246d285a0e"
        );
    }

    #[test]
    fn the_basic_sample_is_a_six_record_tcp_conversation() {
        let bytes = basic_tcp();
        assert_eq!(&bytes[..4], &0xa1b2_c3d4u32.to_le_bytes());
        assert_eq!(&bytes[20..24], &1u32.to_le_bytes(), "Ethernet link type");
        assert_eq!(bytes.len(), 504, "24 + six records with their headers");
        let (frames, truncated) = scan(&bytes);
        assert!(!truncated, "the file ends exactly after the sixth record");
        assert_eq!(frames.len(), 6);
        let mut offset = 24;
        for frame in &frames {
            assert_eq!(
                stored_length(&bytes, offset),
                original_length(&bytes, offset),
                "no record is snaplen-truncated"
            );
            assert_eq!(
                &bytes[offset + 16..offset + 16 + frame.len()],
                frame.as_slice()
            );
            assert_eq!(frame[0], 0x0a, "frame starts with the destination mac");
            offset += 16 + frame.len();
        }
        assert_eq!(offset, bytes.len(), "records fill the file exactly");
    }

    #[test]
    fn every_frame_carries_a_verifiable_ipv4_and_tcp_checksum() {
        let (frames, _truncated) = scan(&basic_tcp());
        assert_eq!(frames.len(), 6);
        for frame in frames {
            let ip = &frame[14..];
            let header_len = usize::from(ip[0] & 0x0f) * 4;
            assert_eq!(inet_checksum(&ip[..header_len]), 0, "IPv4 header checksum");
            let transport = &ip[header_len..];
            let mut pseudo = Vec::with_capacity(12 + transport.len());
            pseudo.extend_from_slice(&ip[12..20]);
            pseudo.push(0);
            pseudo.push(6);
            pseudo.extend_from_slice(&(transport.len() as u16).to_be_bytes());
            pseudo.extend_from_slice(transport);
            assert_eq!(inet_checksum(&pseudo), 0, "TCP checksum");
        }
    }

    #[test]
    fn the_truncated_sample_stops_inside_a_record() {
        let full = basic_tcp();
        let short = truncated_tcp();
        assert!(short.len() < full.len(), "bytes really were removed");
        assert_eq!(&short[..full.len().min(short.len())], &full[..short.len()]);
        let (frames, truncated) = scan(&short);
        assert_eq!(frames.len(), 5, "the sixth record is the incomplete one");
        assert!(truncated, "and the file says so by ending inside it");
        let (full_frames, _end) = scan(&full);
        assert_eq!(full_frames.len(), 6, "the uncut sample holds all six");
        assert!(
            frames
                .iter()
                .zip(&full_frames)
                .all(|(kept, original)| kept == original),
            "the intact records are unchanged"
        );
    }

    #[test]
    fn the_malformed_sample_has_no_container_signature() {
        let bytes = malformed();
        assert_eq!(magic(&bytes), Some(0));
        assert_eq!(magic(&basic_tcp()), Some(0xa1b2_c3d4));
        assert_eq!(magic(&empty()), Some(0xa1b2_c3d4));
        assert!(!known_signature(&bytes), "and no reader would accept it");
        assert!(known_signature(&basic_tcp()));
        assert_eq!(scan(&bytes), (Vec::new(), false));
    }

    #[test]
    fn the_samples_are_distinct_and_named() {
        let list = fixtures();
        assert_eq!(
            list.len(),
            37,
            "four original plus seven behaviour plus eleven exchange plus twelve anomaly plus three acceptance samples"
        );
        let mut names: Vec<&str> = list.iter().map(|fixture| fixture.file).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), list.len(), "one file per sample");
        assert!(list.iter().all(|fixture| !fixture.bytes.is_empty()));
        assert_eq!(empty().len(), 24, "a container with no records");
        assert_eq!(scan(&empty()), (Vec::new(), false));
    }

    #[test]
    fn the_mixed_sample_holds_two_conversations_of_two_kinds() {
        let bytes = mixed_protocol();
        let (frames, truncated) = scan(&bytes);
        assert!(!truncated, "the file ends exactly after the ninth record");
        assert_eq!(frames.len(), 9, "seven TCP records and two UDP records");
        let tcp = frames.iter().filter(|frame| frame[14 + 9] == 6).count();
        let udp = frames.iter().filter(|frame| frame[14 + 9] == 17).count();
        assert_eq!((tcp, udp), (7, 2), "both transports are present");
    }

    #[test]
    fn the_high_flow_sample_carries_eight_unique_address_pairs() {
        let bytes = high_flow_count();
        let (frames, truncated) = scan(&bytes);
        assert!(!truncated, "the file ends exactly after the last record");
        assert_eq!(frames.len(), 56, "eight conversations of seven records");
        let mut servers: Vec<[u8; 4]> = frames
            .iter()
            .map(|frame| frame[30..34].try_into().expect("the destination"))
            .filter(|address| *address != CLIENT)
            .collect();
        servers.sort_unstable();
        servers.dedup();
        assert_eq!(servers.len(), 8, "one server address per conversation");
    }

    #[test]
    fn the_large_sample_is_pcapng_and_holds_the_classic_twins_frames() {
        let bytes = large_pcapng();
        assert_eq!(
            &bytes[..4],
            &[0x0a, 0x0d, 0x0d, 0x0a],
            "the section pattern"
        );
        let (frames, truncated) = scan(&bytes);
        assert!(
            !truncated,
            "the block walk reaches the final length exactly"
        );
        assert_eq!(frames.len(), 105, "handshake, fifty rounds, and the close");
        let (classic_frames, _) = scan(&large_classic());
        assert_eq!(
            frames, classic_frames,
            "the packets survive the container change"
        );
    }

    #[test]
    fn a_pcapng_block_that_crosses_the_file_is_reported_truncated() {
        let whole = large_pcapng();
        let cut = &whole[..whole.len() - 4];
        let (frames, truncated) = scan(cut);
        assert!(truncated, "the walk says where it stopped");
        assert_eq!(frames.len(), 104, "the incomplete final block stays out");
    }

    #[test]
    fn the_scenario_generators_carry_the_documented_shapes() {
        // REQ-006 §12.1-4: two queries, no answers, one direction.
        let (frames, _) = scan(&dns_one_way());
        assert_eq!(frames.len(), 2);
        assert!(frames.iter().all(|frame| frame[14 + 9] == 17), "UDP only");
        // REQ-006 §12.1-8: the first frame is data, no handshake anywhere.
        let (frames, _) = scan(&mid_session_start());
        assert_eq!(frames.len(), 3);
        let first_flags = frames[0][14 + 20 + 13];
        assert_eq!(first_flags, PUSH_ACK, "the capture opens mid-session");
        // REQ-006 §12.1-6: a completed handshake and a repeated segment each way.
        let (frames, _) = scan(&retrans_with_high_rtt());
        assert_eq!(frames.len(), 9);
        // TCP sequence numbers live at Ethernet(14) + IPv4(20) + header offset 4.
        let seqs: Vec<u32> = frames
            .iter()
            .map(|frame| u32::from_be_bytes(frame[38..42].try_into().expect("the sequence")))
            .collect();
        // The client sequence 1001 carries the ack, the request and its retransmission.
        assert_eq!(
            seqs.iter().filter(|seq| **seq == 1_001).count(),
            3,
            "the request side repeats the sequence"
        );
        // The server sequence 5001 carries the answer and its retransmission.
        assert_eq!(
            seqs.iter().filter(|seq| **seq == 5_001).count(),
            2,
            "the answer side repeats the sequence"
        );
    }

    /// The five-tuple one frame belongs to, read the way the generator wrote
    /// it: Ethernet(14) + IPv4 without options, so the protocol sits at +9 and
    /// the ports at +34/+36.
    fn tuple_of(frame: &[u8]) -> ([u8; 4], [u8; 4], u16, u16, u8) {
        let protocol = frame[14 + 9];
        let source: [u8; 4] = frame[14 + 12..14 + 16].try_into().expect("the source");
        let destination: [u8; 4] = frame[14 + 16..14 + 20].try_into().expect("the destination");
        let sport = u16::from_be_bytes(frame[34..36].try_into().expect("the source port"));
        let dport = u16::from_be_bytes(frame[36..38].try_into().expect("the destination port"));
        (source, destination, sport, dport, protocol)
    }

    #[test]
    fn the_bench_datasets_carry_the_shapes_their_names_state() {
        use std::collections::BTreeSet;
        let flows_of = |frames: &[Vec<u8>]| {
            frames
                .iter()
                .map(|frame| {
                    let (source, destination, sport, dport, protocol) = tuple_of(frame);
                    // Both directions of one conversation are one flow: order
                    // the two endpoints so direction does not double-count it.
                    let (low, high) = if (source, sport) <= (destination, dport) {
                        ((source, sport), (destination, dport))
                    } else {
                        ((destination, dport), (source, sport))
                    };
                    (low, high, protocol)
                })
                .collect::<BTreeSet<_>>()
        };
        // PCAP-BENCH-001: complete conversations, one flow per conversation.
        let (frames, truncated) = scan(&bench_small_tcp(4));
        assert!(!truncated && frames.len() == 4 * 6);
        assert_eq!(flows_of(&frames).len(), 4);
        // PCAP-BENCH-002: six frames per short connection, all TCP.
        let (frames, _) = scan(&bench_short_connections(16));
        assert_eq!(frames.len(), 16 * 6);
        assert!(frames.iter().all(|frame| tuple_of(frame).4 == 6));
        // PCAP-BENCH-003: one flow from the handshake to the last round.
        let (frames, _) = scan(&bench_long_lived_flow(32));
        assert_eq!(frames.len(), 3 + 32 * 2);
        assert_eq!(flows_of(&frames).len(), 1);
        // PCAP-BENCH-004: a query and its answer per transaction, all UDP.
        let (frames, _) = scan(&bench_dns_flood(64));
        assert_eq!(frames.len(), 64 * 2);
        assert!(frames.iter().all(|frame| tuple_of(frame).4 == 17));
        // PCAP-BENCH-005: five frames per handshake, one flow each.
        let (frames, _) = scan(&bench_tls_handshakes(16));
        assert_eq!(frames.len(), 16 * 5);
        assert_eq!(flows_of(&frames).len(), 16);
        // PCAP-BENCH-006: the keep-alive connection carries every exchange.
        let (frames, _) = scan(&bench_http_dense(32));
        assert_eq!(frames.len(), 3 + 32 * 2);
        assert_eq!(flows_of(&frames).len(), 1);
        // PCAP-BENCH-007: the handshake, then segment + repeat + zero window +
        // reopen per round.
        let (frames, _) = scan(&bench_retransmission_window(8));
        assert_eq!(frames.len(), 3 + 8 * 4);
        // PCAP-BENCH-008: tcp + dns + http frames interleaved.
        let (frames, _) = scan(&bench_mixed_large(8));
        assert_eq!(frames.len(), 3 + 8 * (6 + 2 + 2));
        let protocols: BTreeSet<u8> = frames.iter().map(|frame| tuple_of(frame).4).collect();
        assert!(protocols.contains(&6) && protocols.contains(&17));
        // PCAP-BENCH-009: every frame rides one direction only.
        let (frames, _) = scan(&bench_one_way(16));
        assert_eq!(frames.len(), 16 * 3);
        assert!(
            frames.iter().all(|frame| tuple_of(frame).0 != SERVER),
            "no server frame anywhere"
        );
        // PCAP-BENCH-010: one flow per tuple, each repeating its handshake.
        let (frames, _) = scan(&bench_high_cardinality(16));
        assert_eq!(frames.len(), 16 * 3);
        assert_eq!(flows_of(&frames).len(), 16);
    }

    /// The container signature, read the way the file writes it: little-endian.
    fn magic(bytes: &[u8]) -> Option<u32> {
        let head: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
        Some(u32::from_le_bytes(head))
    }
}
