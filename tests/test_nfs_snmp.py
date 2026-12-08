"""The MOUNT export list and the SNMPv3 engine discovery: what is sent and how replies are read."""

import struct

import pytest
from test_engine import Conversation

from zeroscope.cli.session import Record, Session, mountd_endpoint
from zeroscope.core.workspace import init_workspace
from zeroscope.execution import metadata, selection


def xdr(text):
    data = text.encode()
    return struct.pack(">I", len(data)) + data + bytes(-len(data) % 4)


def export_reply(xid, *exports):
    body = struct.pack(">6I", xid, 1, 0, 0, 0, 0)
    for path, groups in exports:
        body += struct.pack(">I", 1) + xdr(path)
        body += b"".join(struct.pack(">I", 1) + xdr(group) for group in groups)
        body += struct.pack(">I", 0)
    return body + struct.pack(">I", 0)


def marked(*fragments):
    return b"".join(
        struct.pack(">I", len(part) | (0x80000000 if index == len(fragments) - 1 else 0)) + part
        for index, part in enumerate(fragments)
    )


def test_export_list_is_the_only_call_and_survives_fragmentation():
    reply = export_reply(5, ("/srv/share", ["10.0.0.0/24", "backup"]), ("/srv/pub", []))
    server = Conversation(marked(reply[:20], reply[20:]))
    exchange = metadata.Exchange()
    metadata.nfs(exchange, server, 5, 3)
    assert exchange.attributes == [
        ("nfs_export", "/srv/share for 10.0.0.0/24, backup"),
        ("nfs_export", "/srv/pub for everyone"),
    ]
    sent = bytes(server.sent)
    # program 100005 (mount), version 3, procedure 5 (EXPORT): no MNT, so nothing is mounted.
    assert struct.unpack(">3I", sent[16:28]) == (100005, 3, 5)
    assert len(sent) == 44


@pytest.mark.parametrize(
    "reply",
    [
        export_reply(6, ("/a", [])),  # another transaction
        export_reply(5, ("/a", []))[:-6],  # cut short
        struct.pack(">6I", 5, 1, 0, 0, 0, 1),  # program unavailable
        struct.pack(">7I", 5, 1, 0, 0, 0, 0, 1) + struct.pack(">I", 99999),  # absurd length
    ],
)
def test_a_wrong_or_truncated_export_reply_is_refused(reply):
    with pytest.raises(metadata.ProtocolError):
        metadata.parse_mount_exports(reply, 5)


def test_mountd_is_taken_from_the_portmapper_only_when_it_may_be_queried():
    listed = [("rpc_program", value) for value in ("mountd v1 tcp/892", "mountd v3 tcp/892")]
    assert mountd_endpoint(listed) == (892, "3")
    assert mountd_endpoint([("rpc_program", "mountd v3 udp/892")]) is None
    assert mountd_endpoint([("rpc_program", "nfs v3 tcp/2049")]) is None
    assert mountd_endpoint([("rpc_program", "mountd v3 tcp/9100")]) is None  # printer port
    assert mountd_endpoint([("rpc_program", "mountd v3 tcp/70000")]) is None


def ber(tag, value):
    assert len(value) < 128
    return bytes([tag, len(value)]) + value


def report(engine, boots=7, uptime=300):
    security = ber(4, engine) + ber(2, bytes([boots])) + ber(2, uptime.to_bytes(2, "big"))
    security += ber(4, b"") * 3
    header = ber(2, b"\x4a\x69") + ber(2, b"\x00\xff\xe3") + ber(4, b"\x00") + ber(2, b"\x03")
    message = ber(2, b"\x03") + ber(0x30, header) + ber(4, ber(0x30, security))
    return ber(0x30, message)


@pytest.mark.parametrize(
    "suffix, expected",
    [
        (b"\x01\x0a\x00\x00\x05", ("engine_ipv4", "10.0.0.5")),
        (b"\x03\x00\x50\x56\xaa\xbb\xcc", ("engine_mac", "00-50-56-aa-bb-cc")),
        (b"\x04lab-agent", ("engine_text", "lab-agent")),
        (b"\x80\x12\x34\x56\x78", None),  # enterprise-specific: not interpreted
    ],
)
def test_the_engine_identifier_is_read_as_declared(suffix, expected):
    engine = (0x80000000 | 8072).to_bytes(4, "big") + suffix
    attributes = metadata.parse_snmp_engine(report(engine))
    assert ("enterprise", "8072 (Net-SNMP)") in attributes
    assert ("engine_boots", "7") in attributes and ("engine_uptime_seconds", "300") in attributes
    if expected:
        assert expected in attributes
    else:
        assert not {name for name, _ in attributes} & {"engine_ipv4", "engine_mac", "engine_text"}


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        b"\x30\x03\x02\x01\x01",  # SNMPv2c
        report(b"\x80\x00\x1f\x88" + b"\x80" + bytes(8))[:20],
        report(b"\x01\x02"),  # engine identifier too short
    ],
)
def test_a_reply_that_is_not_an_engine_report_is_refused(reply):
    with pytest.raises(metadata.ProtocolError):
        metadata.parse_snmp_engine(reply)


def test_discovery_carries_no_community_or_user():
    assert b"public" not in metadata.SNMP_DISCOVERY and b"private" not in metadata.SNMP_DISCOVERY
    # msgUserSecurityParameters: empty engine id, boots, time, user name and both digests.
    assert bytes.fromhex("300e040002010002010004000400 0400".replace(" ", "")) in (
        metadata.SNMP_DISCOVERY
    )


@pytest.mark.parametrize(
    "programs, skip, expected",
    [
        (["mountd v3 tcp/20048"], (), [("rpc", 111, None), ("nfs", 20048, "3")]),
        (["mountd v3 tcp/20048"], ("nfs",), [("rpc", 111, None)]),
        (["nfs v3 tcp/2049"], (), [("rpc", 111, None)]),
    ],
)
def test_exports_are_asked_only_after_the_portmapper_names_mountd(
    tmp_path, monkeypatch, programs, skip, expected
):
    asked = []

    session = Session(init_workspace(tmp_path / "w"), "192.0.2.10")
    session.skip = frozenset(skip)

    def probe(name, port, *, variant=None, **options):
        asked.append((name, port, variant))
        if name == "rpc":
            session.mountd = mountd_endpoint([("rpc_program", value) for value in programs])
        session.records.append(Record(name, "completed"))

    monkeypatch.setattr(session, "probe", probe)
    session.follow_up(selection.Step("rpc", 111), words=None, options=None, domain=None)
    assert asked == expected
