"""Minimal DHCPv4 (RFC 2131/2132) packet encode/decode, standard library only.

This is enough of the protocol for the migration lab: DISCOVER/OFFER/REQUEST/
ACK/NAK/DECLINE/RELEASE/INFORM plus the options the lab actually uses.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

BOOTREQUEST = 1
BOOTREPLY = 2

BROADCAST_FLAG = 0x8000

# DHCP message types
DISCOVER = 1
OFFER = 2
REQUEST = 3
DECLINE = 4
ACK = 5
NAK = 6
RELEASE = 7
INFORM = 8

MSG_NAMES = {
    DISCOVER: "DISCOVER", OFFER: "OFFER", REQUEST: "REQUEST",
    DECLINE: "DECLINE", ACK: "ACK", NAK: "NAK",
    RELEASE: "RELEASE", INFORM: "INFORM",
}
MSG_IDS = {v: k for k, v in MSG_NAMES.items()}

# Common options
OPT_PAD = 0
OPT_SUBNET_MASK = 1
OPT_ROUTER = 3
OPT_DNS = 6
OPT_BROADCAST = 28
OPT_REQUESTED_IP = 50
OPT_LEASE_TIME = 51
OPT_MSG_TYPE = 53
OPT_SERVER_ID = 54
OPT_PARAM_REQUEST = 55
OPT_RENEWAL_TIME = 58
OPT_REBINDING_TIME = 59
OPT_VENDOR = 60
OPT_CLIENT_ID = 61
# Private-use option (RFC 2132 reserves 224-254): a per-OFFER nonce echoed by
# the lab's stepwise test client so a replayed old REQUEST can never confirm
# a newer OFFER, even when IP and MAC are identical.
OPT_OFFER_TOKEN = 224
OPT_END = 255

MAGIC_COOKIE = 0x63825363


@dataclass
class DHCPPacket:
    op: int = BOOTREQUEST
    htype: int = 1
    hlen: int = 6
    hops: int = 0
    xid: int = 0
    secs: int = 0
    flags: int = 0
    ciaddr: str = "0.0.0.0"
    yiaddr: str = "0.0.0.0"
    siaddr: str = "0.0.0.0"
    giaddr: str = "0.0.0.0"
    chaddr: bytes = b""
    sname: bytes = b""
    file: bytes = b""
    options: dict[int, bytes] = field(default_factory=dict)

    # ---- option helpers -------------------------------------------------
    @property
    def msg_type(self) -> int | None:
        raw = self.options.get(OPT_MSG_TYPE)
        return raw[0] if raw else None

    @property
    def server_id(self) -> str | None:
        raw = self.options.get(OPT_SERVER_ID)
        return _ip(raw) if raw and len(raw) == 4 else None

    @property
    def requested_ip(self) -> str | None:
        raw = self.options.get(OPT_REQUESTED_IP)
        return _ip(raw) if raw and len(raw) == 4 else None

    @property
    def lease_time(self) -> int | None:
        raw = self.options.get(OPT_LEASE_TIME)
        return struct.unpack("!I", raw)[0] if raw and len(raw) == 4 else None

    @property
    def client_id(self) -> bytes | None:
        return self.options.get(OPT_CLIENT_ID)

    def opt_ip(self, code: int) -> str | None:
        raw = self.options.get(code)
        return _ip(raw) if raw and len(raw) == 4 else None

    def opt_ip_list(self, code: int) -> list[str]:
        raw = self.options.get(code, b"")
        return [_ip(raw[i:i + 4]) for i in range(0, len(raw) - len(raw) % 4, 4)]

    # ---- encode / decode ------------------------------------------------
    def encode(self) -> bytes:
        ch = (self.chaddr or b"").ljust(16, b"\x00")[:16]
        header = struct.pack(
            "!BBBBIHHIIII",
            self.op, self.htype, self.hlen, self.hops,
            self.xid, self.secs, self.flags,
            _ip_u32(self.ciaddr), _ip_u32(self.yiaddr),
            _ip_u32(self.siaddr), _ip_u32(self.giaddr),
        )
        out = (
            header
            + ch
            + (self.sname or b"").ljust(64, b"\x00")[:64]
            + (self.file or b"").ljust(128, b"\x00")[:128]
            + struct.pack("!I", MAGIC_COOKIE)
        )
        for code, val in sorted(self.options.items(), key=lambda kv: kv[0]):
            if code in (OPT_PAD, OPT_END):
                continue
            out += bytes([code, len(val)]) + val
        out += bytes([OPT_END])
        if len(out) < 300:  # RFC minimum BOOTP message size
            out = out.ljust(300, b"\x00")
        return out


def parse_packet(data: bytes) -> DHCPPacket:
    if len(data) < 240:
        raise ValueError("DHCP packet shorter than 240 bytes")
    (op, htype, hlen, hops, xid, secs, flags,
     ci, yi, si, gi) = struct.unpack("!BBBBIHHIIII", data[:28])
    chaddr = data[28:28 + hlen]
    sname = data[44:108]
    fname = data[108:236]
    cookie = struct.unpack("!I", data[236:240])[0]
    if cookie != MAGIC_COOKIE:
        raise ValueError("bad DHCP magic cookie")
    pkt = DHCPPacket(
        op=op, htype=htype, hlen=hlen, hops=hops, xid=xid, secs=secs,
        flags=flags,
        ciaddr=_u32_ip(ci), yiaddr=_u32_ip(yi),
        siaddr=_u32_ip(si), giaddr=_u32_ip(gi),
        chaddr=chaddr, sname=sname, file=fname,
    )
    body = data[240:]
    i = 0
    while i < len(body):
        code = body[i]
        i += 1
        if code == OPT_END:
            break
        if code == OPT_PAD:
            continue
        if i >= len(body):
            break
        length = body[i]
        i += 1
        pkt.options[code] = body[i:i + length]
        i += length
    return pkt


# ---- option builders ----------------------------------------------------
def opt_msg_type(t: int) -> tuple[int, bytes]:
    return OPT_MSG_TYPE, bytes([t])


def opt_server_id(ip: str) -> tuple[int, bytes]:
    return OPT_SERVER_ID, _ip_bytes(ip)


def opt_lease_time(seconds: int) -> tuple[int, bytes]:
    return OPT_LEASE_TIME, struct.pack("!I", max(0, int(seconds)))


def opt_requested_ip(ip: str) -> tuple[int, bytes]:
    return OPT_REQUESTED_IP, _ip_bytes(ip)


def opt_simple(code: int, value: bytes) -> tuple[int, bytes]:
    return code, value


# ---- ip helpers ---------------------------------------------------------
def _ip_u32(ip: str) -> int:
    parts = (ip or "0.0.0.0").split(".")
    if len(parts) != 4:
        raise ValueError(f"bad ipv4: {ip!r}")
    return struct.unpack("!I", bytes(int(p) for p in parts))[0]


def _u32_ip(value: int) -> str:
    return ".".join(str(b) for b in struct.pack("!I", value))


def _ip_bytes(ip: str) -> bytes:
    return struct.pack("!I", _ip_u32(ip))


def _ip(raw: bytes) -> str:
    return _u32_ip(struct.unpack("!I", raw)[0])


def ip_to_int(ip: str) -> int:
    return _ip_u32(ip)


def int_to_ip(value: int) -> str:
    return _u32_ip(value)


def cidr_hosts(cidr: str) -> tuple[int, int]:
    """Return (first_host, last_host) integer bounds of a /24-style CIDR."""
    net, _, bits = cidr.partition("/")
    bits = int(bits)
    base = _ip_u32(net)
    mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
    network = base & mask
    first = network + 1
    last = (network | (~mask & 0xFFFFFFFF)) - 1
    return first, last


def in_cidr(ip: str, cidr: str) -> bool:
    first, last = cidr_hosts(cidr)
    return first <= _ip_u32(ip) <= last
