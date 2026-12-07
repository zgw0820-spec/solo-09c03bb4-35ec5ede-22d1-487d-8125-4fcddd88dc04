"""Real UDP DHCPv4 test client used by the migration web console.

It performs genuine DISCOVER/OFFER/REQUEST/ACK exchanges over a local UDP
socket (no privileged raw sockets needed), can replay a late REQUEST for an
old OFFER, and can send DECLINE. Broadcast or unicast targets are both
supported so the same code works in Docker (L2 broadcast) and in the local
loopback lab (unicast to high ports).

The stepwise web panel keeps one long-lived client instance (see
``app.lab_session.StepLab``) and drives one DISCOVER / REQUEST at a time;
every received packet is decoded for the page. OFFERs carry a private
option-224 token that the client echoes in REQUEST, which lets the lab prove
that a replayed old REQUEST cannot confirm a newer OFFER for the same IP/MAC.
"""
from __future__ import annotations

import secrets
import socket
import struct
import time

from . import protocol as p

CLIENT_PORT = 68

OPTION_NAMES = {
    p.OPT_SUBNET_MASK: "subnet-mask",
    p.OPT_ROUTER: "router",
    p.OPT_DNS: "dns",
    p.OPT_BROADCAST: "broadcast",
    p.OPT_REQUESTED_IP: "requested-ip",
    p.OPT_LEASE_TIME: "lease-time",
    p.OPT_MSG_TYPE: "msg-type",
    p.OPT_SERVER_ID: "server-id",
    p.OPT_PARAM_REQUEST: "param-request-list",
    p.OPT_RENEWAL_TIME: "renewal-time",
    p.OPT_REBINDING_TIME: "rebinding-time",
    p.OPT_VENDOR: "vendor-id",
    p.OPT_CLIENT_ID: "client-id",
    p.OPT_OFFER_TOKEN: "offer-token(224)",
}


def describe_packet(reply: p.DHCPPacket,
                    addr: tuple[str, int] | None = None) -> dict:
    """JSON-safe, human-readable decoding of a received DHCP packet."""
    opts = []
    for code, raw in sorted(reply.options.items()):
        item: dict = {"code": code,
                      "name": OPTION_NAMES.get(code, f"private-opt-{code}"),
                      "length": len(raw), "hex": raw.hex()}
        if code == p.OPT_MSG_TYPE and raw:
            item["value"] = p.MSG_NAMES.get(raw[0], str(raw[0]))
        elif code in (p.OPT_SUBNET_MASK, p.OPT_ROUTER, p.OPT_DNS,
                      p.OPT_BROADCAST, p.OPT_REQUESTED_IP, p.OPT_SERVER_ID) \
                and len(raw) == 4:
            item["ip"] = p._ip(raw)
        elif code in (p.OPT_LEASE_TIME, p.OPT_RENEWAL_TIME,
                     p.OPT_REBINDING_TIME) and len(raw) == 4:
            item["seconds"] = struct.unpack("!I", raw)[0]
        elif code == p.OPT_OFFER_TOKEN:
            item["token"] = raw.hex()
        elif code == p.OPT_CLIENT_ID:
            item["client_id_hex"] = raw.hex()
        opts.append(item)
    return {
        "from": addr[0] if addr else "local",
        "from_port": addr[1] if addr else None,
        "op": "BOOTREPLY" if reply.op == p.BOOTREPLY else "BOOTREQUEST",
        "type": p.MSG_NAMES.get(reply.msg_type or 0, str(reply.msg_type)),
        "msg_type_code": reply.msg_type,
        "xid": hex(reply.xid),
        "xid_int": reply.xid,
        "ciaddr": reply.ciaddr,
        "yiaddr": reply.yiaddr,
        "siaddr": reply.siaddr,
        "giaddr": reply.giaddr,
        "chaddr": reply.chaddr.hex(":"),
        "flags": hex(reply.flags),
        "server_id": reply.server_id,
        "requested_ip": reply.requested_ip,
        "lease_seconds": reply.lease_time,
        "offer_token": (reply.options.get(p.OPT_OFFER_TOKEN).hex()
                         if reply.options.get(p.OPT_OFFER_TOKEN) else None),
        "options": opts,
        "raw_hex": reply.encode().hex(),
    }


def _is_broadcast(host: str) -> bool:
    return host in ("255.255.255.255",) or host.endswith(".255")


def random_mac() -> str:
    raw = b"\x02" + secrets.token_bytes(5)  # locally administered, unicast
    return raw.hex(":")


def mac_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


class DHCPClient:
    def __init__(self, timeout: float = 3.0, client_port: int = CLIENT_PORT):
        self.timeout = timeout
        self.client_port = client_port
        self.sock: socket.socket | None = None

    def open(self) -> "DHCPClient":
        if self.sock is not None:
            return self
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("0.0.0.0", self.client_port))
        sock.settimeout(self.timeout)
        self.sock = sock
        return self

    def close(self) -> None:
        if self.sock:
            self.sock.close()
            self.sock = None

    def __enter__(self) -> "DHCPClient":
        return self.open()

    def __exit__(self, *exc) -> None:
        self.close()

    # ---- low level ------------------------------------------------------
    def _send(self, pkt: p.DHCPPacket, target: tuple[str, int]) -> None:
        assert self.sock is not None
        self.sock.sendto(pkt.encode(), target)

    def _recv_replies(self, deadline: float) -> list[tuple[p.DHCPPacket, tuple]]:
        replies = []
        while time.time() < deadline:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            assert self.sock is not None
            self.sock.settimeout(min(remaining, 0.5))
            try:
                data, addr = self.sock.recvfrom(4096)
                reply = p.parse_packet(data)
            except socket.timeout:
                continue
            except OSError:
                break
            if reply.op == p.BOOTREPLY:
                replies.append((reply, addr))
        return replies

    def collect_xid(self, xid: int, timeout: float,
                    msg_types: set[int] | None = None,
                    quiet_grace: float = 0.35
                    ) -> list[tuple[p.DHCPPacket, tuple]]:
        """Collect replies matching one transaction xid.

        Returns early once at least one matching packet arrived and the link
        has been quiet for ``quiet_grace`` seconds; a silent server still
        consumes the full ``timeout``.
        """
        assert self.sock is not None
        deadline = time.time() + timeout
        got: list[tuple[p.DHCPPacket, tuple]] = []
        quiet_deadline: float | None = None
        while time.time() < deadline:
            now = time.time()
            if quiet_deadline is not None and now >= quiet_deadline:
                break
            remaining = deadline - now
            self.sock.settimeout(min(remaining, 0.5))
            try:
                data, addr = self.sock.recvfrom(4096)
                reply = p.parse_packet(data)
            except socket.timeout:
                continue
            except OSError:
                break
            if reply.op != p.BOOTREPLY or reply.xid != xid:
                continue
            if msg_types is not None and reply.msg_type not in msg_types:
                continue
            got.append((reply, addr))
            quiet_deadline = time.time() + quiet_grace
        return got

    def _build(self, mtype: int, mac: str, xid: int,
               requested_ip: str | None = None,
               server_id: str | None = None,
               ciaddr: str = "0.0.0.0",
               broadcast: bool = True,
               offer_token: bytes | None = None) -> p.DHCPPacket:
        opts: dict[int, bytes] = {
            p.OPT_MSG_TYPE: bytes([mtype]),
            p.OPT_CLIENT_ID: b"\x01" + mac_bytes(mac),
            p.OPT_PARAM_REQUEST: bytes([p.OPT_SUBNET_MASK, p.OPT_ROUTER,
                                        p.OPT_DNS, p.OPT_BROADCAST]),
        }
        if requested_ip:
            opts[p.OPT_REQUESTED_IP] = p._ip_bytes(requested_ip)
        if server_id:
            opts[p.OPT_SERVER_ID] = p._ip_bytes(server_id)
        if offer_token is not None:
            opts[p.OPT_OFFER_TOKEN] = offer_token
        return p.DHCPPacket(
            op=p.BOOTREQUEST, xid=xid,
            flags=p.BROADCAST_FLAG if broadcast else 0,
            ciaddr=ciaddr, chaddr=mac_bytes(mac), options=opts,
        )

    @staticmethod
    def _summarize(reply: p.DHCPPacket, addr: tuple) -> dict:
        return {
            "from": addr[0],
            "from_port": addr[1],
            # server_id (DHCP opt 54) identifies the answering instance even
            # when both servers share a loopback address in local labs.
            "server_id": reply.server_id,
            "type": p.MSG_NAMES.get(reply.msg_type or 0, str(reply.msg_type)),
            "yiaddr": reply.yiaddr,
            "lease_seconds": reply.lease_time,
            "xid": hex(reply.xid),
        }

    # ---- scenarios ------------------------------------------------------
    def dora(self, mac: str, targets: list[tuple[str, int]],
             requested_ip: str | None = None) -> dict:
        """Full DISCOVER -> OFFER -> REQUEST -> ACK against real servers."""
        xid = secrets.randbits(32)
        discover = self._build(p.DISCOVER, mac, xid, requested_ip=requested_ip)
        if any(_is_broadcast(t[0]) for t in targets):
            # one broadcast reaches every server on the L2 segment
            self._send(discover, next(t for t in targets if _is_broadcast(t[0])))
        else:
            for target in targets:
                self._send(discover, target)
        deadline = time.time() + self.timeout
        offers: list[tuple[p.DHCPPacket, tuple]] = []
        seen_offer_keys: set[tuple] = set()
        for reply, addr in self._recv_replies(deadline):
            if reply.xid == xid and reply.msg_type == p.OFFER:
                key = (reply.server_id, reply.yiaddr)
                if key not in seen_offer_keys:
                    seen_offer_keys.add(key)
                    offers.append((reply, addr))
        if not offers:
            return {"ok": False, "stage": "DISCOVER", "error": "no OFFER received",
                    "mac": mac, "replies": []}
        # Prefer an offer matching the explicitly requested IP, then lowest IP.
        offers.sort(key=lambda o: (
            0 if requested_ip and o[0].yiaddr == requested_ip else 1,
            p.ip_to_int(o[0].yiaddr)))
        offer, offer_addr = offers[0]
        # Echo the per-OFFER token (option 224) so the server can bind this
        # REQUEST to the exact OFFER it issued, including re-offers of the
        # same IP to the same MAC.
        offer_token = offer.options.get(p.OPT_OFFER_TOKEN)
        request = self._build(
            p.REQUEST, mac, xid,
            requested_ip=offer.yiaddr, server_id=offer.server_id,
            offer_token=offer_token,
        )
        # Send REQUEST to the selected server. In broadcast mode (Docker L2)
        # a single broadcast suffices; in unicast/loopback mode target it
        # directly. Sending both would deliver two copies on the same host.
        unicast_mode = all(not _is_broadcast(t[0]) for t in targets)
        if unicast_mode:
            self._send(request, offer_addr)
        else:
            for target in targets:
                self._send(request, target)
            if not any(_is_broadcast(t[0]) for t in targets):
                self._send(request, offer_addr)
        deadline = time.time() + self.timeout
        acks, naks, others = [], [], []
        seen: set[tuple] = set()
        for reply, addr in self._recv_replies(deadline):
            if reply.xid != xid:
                continue
            key = (reply.msg_type, reply.server_id, reply.yiaddr)
            if key in seen:
                continue
            seen.add(key)
            if reply.msg_type == p.ACK:
                acks.append((reply, addr))
            elif reply.msg_type == p.NAK:
                naks.append((reply, addr))
            elif reply.msg_type != p.OFFER:
                others.append(self._summarize(reply, addr))
        return {
            "ok": bool(acks),
            "mac": mac,
            "offers": [self._summarize(r, a) for r, a in offers],
            "selected_offer": self._summarize(offer, offer_addr),
            "acks": [self._summarize(r, a) for r, a in acks],
            "naks": [self._summarize(r, a) for r, a in naks],
            "others": others,
            "error": None if acks else (
                f"NAK from {[n[1][0] for n in naks]}" if naks else "no ACK received"),
        }

    def late_request(self, mac: str, target: tuple[str, int],
                     requested_ip: str, server_id: str,
                     stale_xid: int | None = None) -> dict:
        """Replay a REQUEST that matches an old OFFER the server no longer
        owns. A compliant migrated-away server must answer NAK, never ACK."""
        xid = stale_xid or secrets.randbits(32)
        request = self._build(
            p.REQUEST, mac, xid,
            requested_ip=requested_ip, server_id=server_id,
        )
        self._send(request, target)
        deadline = time.time() + self.timeout
        got = []
        for reply, addr in self._recv_replies(deadline):
            if reply.xid == xid:
                got.append((reply, addr))
        types = [self._summarize(r, a) for r, a in got]
        acked = any(r.msg_type == p.ACK for r, _ in got)
        nak = next((self._summarize(r, a) for r, a in got
                    if r.msg_type == p.NAK), None)
        return {
            "ok": not acked,
            "mac": mac,
            "requested_ip": requested_ip,
            "server_id": server_id,
            "replies": types,
            "verdict": "NAK (correct)" if nak else
                       ("ACK (VIOLATION)" if acked else "silent (no ACK, acceptable)"),
        }

    def decline(self, mac: str, target: tuple[str, int],
                ip: str, server_id: str) -> dict:
        xid = secrets.randbits(32)
        pkt = self._build(p.DECLINE, mac, xid,
                          requested_ip=ip, server_id=server_id)
        self._send(pkt, target)
        return {"ok": True, "ip": ip, "xid": hex(xid)}
