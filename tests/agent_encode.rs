//! Encode as an agent / notification originator, using only the public API.
//!
//! These live outside the crate deliberately: the point of exposing `pdu::build`
//! and `v3::build` is that a downstream user can answer a request and send a
//! trap. An in-crate test would pass even if the items were `pub(crate)`.

use snmp2::{pdu, snmp, MessageType, Oid, Pdu, Value, Version};

fn sys_descr() -> Oid<'static> {
    Oid::from(&[1, 3, 6, 1, 2, 1, 1, 1, 0]).unwrap()
}

#[test]
fn encode_a_v2c_response() {
    let oid = sys_descr();
    let values = [(&oid, Value::OctetString(b"test agent"))];

    let mut buf = pdu::Buf::default();
    pdu::build(
        Version::V2C,
        b"public",
        snmp::MSG_RESPONSE,
        4242,
        &values,
        0, // error_status
        0, // error_index
        &mut buf,
        None,
        pdu::is_reportable(MessageType::Response),
        None,
    )
    .unwrap();

    let parsed = Pdu::from_bytes(&buf).unwrap();
    assert_eq!(parsed.message_type, MessageType::Response);
    assert_eq!(parsed.req_id, 4242);
    assert_eq!(parsed.error_status, 0);

    let (name, value) = parsed.varbinds.clone().next().unwrap();
    assert_eq!(name, sys_descr());
    assert!(matches!(value, Value::OctetString(b"test agent")));
}

#[test]
fn encode_a_v2c_error_response() {
    // For replies the two repetition arguments carry error_status / error_index.
    let oid = sys_descr();
    let values = [(&oid, Value::Null)];

    let mut buf = pdu::Buf::default();
    pdu::build(
        Version::V2C,
        b"public",
        snmp::MSG_RESPONSE,
        1,
        &values,
        5, // genErr
        1, // failing varbind index
        &mut buf,
        None,
        false,
        None,
    )
    .unwrap();

    let parsed = Pdu::from_bytes(&buf).unwrap();
    assert_eq!(parsed.error_status, 5);
    assert_eq!(parsed.error_index, 1);
}

#[test]
fn encode_a_v1_trap() {
    // v1 traps are a different PDU shape entirely, so they get their own case.
    let oid = sys_descr();
    let values = [(&oid, Value::OctetString(b"link down"))];

    let mut buf = pdu::Buf::default();
    pdu::build(
        Version::V1,
        b"public",
        snmp::MSG_TRAP,
        0,
        &values,
        0,
        0,
        &mut buf,
        None,
        false,
        None,
    )
    .unwrap();

    assert!(!buf.to_vec().is_empty());
}

#[cfg(feature = "v3")]
#[test]
fn encode_a_v3_trap_as_the_authoritative_engine() {
    use snmp2::v3;

    // A notification originator is its own authoritative engine: it sets the
    // engine id (which localizes the keys) and its own boots/time counters.
    let security = v3::Security::new(b"authuser", b"auth-passphrase")
        .with_auth_protocol(v3::AuthProtocol::Sha1)
        .with_auth(v3::Auth::AuthNoPriv)
        .with_engine_id(&[0x80, 0x00, 0x01, 0x02, 0x03])
        .unwrap()
        .with_engine_boots_and_time(7, 1234);

    let oid = sys_descr();
    let values = [(&oid, Value::OctetString(b"node down"))];

    let mut buf = pdu::Buf::default();
    v3::build(
        snmp::MSG_TRAP,
        99,
        &values,
        0,
        0,
        &mut buf,
        Some(&security),
        pdu::is_reportable(MessageType::Trap),
        None,
    )
    .unwrap();

    let bytes = buf.to_vec();
    assert!(!bytes.is_empty());

    // Round-trip through the crate's own parser as the oracle.
    let mut verifier = security.clone();
    let parsed = Pdu::from_bytes_with_security(&bytes, Some(&mut verifier)).unwrap();
    assert_eq!(parsed.version().unwrap(), Version::V3);
    assert_eq!(parsed.req_id, 99);
    assert_eq!(parsed.message_type, MessageType::Trap);
}

#[cfg(feature = "v3")]
#[test]
fn encode_a_v3_report() {
    use snmp2::v3;

    // usmStatsUnknownEngineIDs — what an agent returns to bootstrap discovery.
    let usm_stats_unknown_engine_ids = Oid::from(&[1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0]).unwrap();
    let values = [(&usm_stats_unknown_engine_ids, Value::Counter32(1))];

    let security = v3::Security::new(b"authuser", b"")
        .with_auth(v3::Auth::NoAuthNoPriv)
        .with_engine_id(&[0x80, 0x00, 0x01, 0x02, 0x03])
        .unwrap();

    let mut buf = pdu::Buf::default();
    v3::build(
        snmp::MSG_REPORT,
        1,
        &values,
        0,
        0,
        &mut buf,
        Some(&security),
        pdu::is_reportable(MessageType::Report),
        None,
    )
    .unwrap();

    assert!(!buf.to_vec().is_empty());
}

#[cfg(feature = "v3")]
#[test]
fn a_reply_can_echo_the_requests_msg_id() {
    use snmp2::v3;

    // RFC 3412 §7.1: a Response echoes the request's msgID. That is a separate
    // field from the PDU request-id and, in practice, a different value — a
    // real net-snmp v3 probe was observed with msgID 1039603211 and request-id
    // 1164616011. Reusing the request-id would leave the reply unmatchable.
    let security = v3::Security::new(b"user", b"")
        .with_auth(v3::Auth::NoAuthNoPriv)
        .with_engine_id(&[0x80, 0x00, 0x01, 0x02, 0x03])
        .unwrap();

    let oid = sys_descr();
    let values = [(&oid, Value::Integer(1))];

    let build = |msg_id: Option<i32>| {
        let mut buf = pdu::Buf::default();
        v3::build(
            snmp::MSG_RESPONSE,
            1_164_616_011,
            &values,
            0,
            0,
            &mut buf,
            Some(&security),
            false,
            msg_id,
        )
        .unwrap();
        let bytes = buf.to_vec();
        let mut verifier = security.clone();
        Pdu::from_bytes_with_security(&bytes, Some(&mut verifier))
            .unwrap()
            .v3_msg_id
    };

    assert_eq!(
        build(Some(1_039_603_211)),
        1_039_603_211,
        "an explicit msgID must reach the wire"
    );
    assert_eq!(
        build(None),
        1_164_616_011,
        "None keeps the old behaviour of reusing the request-id"
    );
}

#[cfg(feature = "v3")]
#[test]
fn an_unauthenticated_message_has_empty_auth_params() {
    use snmp2::v3;

    // RFC 3414 §3.1: msgAuthenticationParameters must be zero-length when the
    // message is not authenticated. Emitting a digest-sized run of zeros makes
    // the message non-conformant and net-snmp drops it — which is exactly how
    // this surfaced, as a discovery Report that never got a reply.
    let security = v3::Security::new(b"user", b"")
        .with_auth(v3::Auth::NoAuthNoPriv)
        .with_engine_id(&[0x80, 0x01, 0x01, 0x9a, 0x04])
        .unwrap();

    let oid = Oid::from(&[1u64, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0]).unwrap();
    let values = [(&oid, Value::Counter32(1))];
    let mut buf = pdu::Buf::default();
    v3::build(
        snmp::MSG_REPORT,
        1,
        &values,
        0,
        0,
        &mut buf,
        Some(&security),
        false,
        Some(7),
    )
    .unwrap();
    let bytes = buf.to_vec();

    // msgFlags is `04 01 00` for noAuthNoPriv; the authParams OCTET STRING that
    // follows the username inside msgSecurityParameters must be `04 00`.
    let username = b"user";
    let at = bytes
        .windows(username.len())
        .position(|w| w == username)
        .expect("username must appear in the security parameters");
    let after_username = at + username.len();
    assert_eq!(
        &bytes[after_username..after_username + 2],
        &[0x04, 0x00],
        "authParams must be a zero-length OCTET STRING, got {:02x?}",
        &bytes[after_username..after_username + 4]
    );
}
