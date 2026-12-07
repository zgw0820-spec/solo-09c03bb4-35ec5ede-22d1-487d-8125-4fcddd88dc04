"""Stateful, step-by-step real-UDP DHCP trial session for the web console.

One ``StepLab`` owns a single bound client socket (the console's DHCP client
port, UDP/68 in Compose and 1069 in the local loopback lab). The browser
drives one DISCOVER / REQUEST at a time; every exchanged packet is decoded
and returned so the page can show the actual replies ("实收回包").

The guided ``stale_demo`` reproduces the hard requirement: the same address
is offered twice to the same MAC with two different offer tokens, and the
REQUEST built from the *first* OFFER (old token / old xid) must be rejected
while the REQUEST for the second OFFER is confirmed.
"""
from __future__ import annotations

import secrets
import threading
import time
from typing import Any

from . import protocol as p
from .dhcp_client import DHCPClient, describe_packet, random_mac

Target = tuple[str, int]


class StepLab:
    def __init__(self, client_port: int, timeout: float = 3.0):
        self.client_port = client_port
        self.timeout = timeout
        self._client = DHCPClient(timeout=timeout, client_port=client_port)
        self._lock = threading.RLock()
        self._opened = False
        self.rounds: list[dict[str, Any]] = []
        self._seq = 0

    # ---- lifecycle ------------------------------------------------------
    def _ensure_open(self) -> None:
        if not self._opened:
            self._client.open()
            self._opened = True

    def reset(self) -> dict:
        with self._lock:
            self.rounds.clear()
            return {"ok": True, "rounds": 0}

    def dora_once(self, mac: str, targets: list[Target],
                  requested_ip: str | None = None) -> dict:
        """Full one-shot DORA on the shared socket (section ② endpoint)."""
        with self._lock:
            self._ensure_open()
            return self._client.dora(mac, targets, requested_ip=requested_ip)

    def late_once(self, mac: str, target: Target, requested_ip: str,
                  server_id: str) -> dict:
        with self._lock:
            self._ensure_open()
            return self._client.late_request(mac, target, requested_ip, server_id)

    # ---- round helpers --------------------------------------------------
    def _public_round(self, rnd: dict) -> dict:
        return {
            "round_id": rnd["id"],
            "mac": rnd["mac"],
            "xid": hex(rnd["xid"]),
            "requested_ip": rnd["requested_ip"],
            "target": f"{rnd['target'][0]}:{rnd['target'][1]}",
            "sent_at": rnd["sent_at"],
            "offers": [o["detail"] for o in rnd["offers"]],
        }

    def _latest(self, round_id: str | None) -> dict | None:
        if round_id:
            return next((r for r in self.rounds if r["id"] == round_id), None)
        return self.rounds[-1] if self.rounds else None

    def _discover_locked(self, mac: str, target: Target,
                         requested_ip: str | None, timeout: float) -> dict:
        self._ensure_open()
        xid = secrets.randbits(32)
        pkt = self._client._build(p.DISCOVER, mac, xid,
                                  requested_ip=requested_ip, broadcast=True)
        self._client._send(pkt, target)
        raw = self._client.collect_xid(xid, timeout, {p.OFFER})
        offers = [{"detail": describe_packet(reply, addr),
                   "_pkt": reply, "_addr": addr} for reply, addr in raw]
        self._seq += 1
        rnd = {"id": f"r{self._seq}", "xid": xid, "mac": mac,
               "requested_ip": requested_ip, "target": target,
               "sent_at": time.time(), "offers": offers}
        self.rounds.append(rnd)
        return self._public_round(rnd) | {
            "ok": bool(offers),
            "error": None if offers else (
                "未收到 OFFER：该 MAC 可能不是登记抢修终端，而保留下限已使本段"
                "对普通终端无满足条件的空位；也可能段被暂缓/归属其它实例或 UDP 不通。"),
        }

    def discover(self, mac: str | None, target: Target,
                 requested_ip: str | None = None, timeout: float = 2.0) -> dict:
        with self._lock:
            return self._discover_locked(mac or random_mac(), target,
                                         requested_ip, timeout)

    def _send_request_for_offer(self, rnd: dict, offer: dict,
                                token_override: str | None = None
                                ) -> tuple[dict, list[dict]]:
        opkt: p.DHCPPacket = offer["_pkt"]
        oaddr: Target = offer["_addr"]
        token = opkt.options.get(p.OPT_OFFER_TOKEN)
        if token_override is not None:
            token = bytes.fromhex(token_override) if token_override else None
        req = self._client._build(
            p.REQUEST, rnd["mac"], rnd["xid"],
            requested_ip=opkt.yiaddr, server_id=opkt.server_id,
            offer_token=token)
        self._client._send(req, oaddr)
        raw = self._client.collect_xid(rnd["xid"], self.timeout)
        replies = [describe_packet(reply, addr) for reply, addr in raw]
        req_desc = describe_packet(req, ("console-step", self.client_port))
        return req_desc, replies

    @staticmethod
    def _verdict(replies: list[dict]) -> str:
        if any(r["type"] == "ACK" for r in replies):
            return "ACK (confirmed)"
        if any(r["type"] == "NAK" for r in replies):
            return "NAK (rejected)"
        return "silent (no reply)"

    def request(self, round_id: str | None = None,
                token_hex: str | None = None) -> dict:
        with self._lock:
            rnd = self._latest(round_id)
            if not rnd or not rnd["offers"]:
                return {"ok": False, "error": "没有可用的 OFFER 轮次，请先执行步骤 1 DISCOVER"}
            offer = rnd["offers"][0]
            req_desc, replies = self._send_request_for_offer(
                rnd, offer, token_override=token_hex)
            ack = next((r for r in replies if r["type"] == "ACK"), None)
            nak = next((r for r in replies if r["type"] == "NAK"), None)
            return {
                "ok": ack is not None,
                "round_id": rnd["id"], "mac": rnd["mac"],
                "requested_ip": offer["detail"]["yiaddr"],
                "token": req_desc["offer_token"],
                "request_packet": req_desc,
                "replies": replies,
                "ack": ack, "nak": nak,
                "verdict": self._verdict(replies),
            }

    def stale_demo(self, mac: str | None = None,
                   target: Target | None = None,
                   timeout: float = 2.0,
                   requested_ip: str | None = None) -> dict:
        """Two OFFERs for the same MAC/IP with fresh tokens; replay the
        first (old-token) REQUEST, then the second (new-token) REQUEST.

        ``requested_ip`` optionally pins the first DISCOVER to an address in a
        chosen segment; the second DISCOVER relies on same-MAC offer affinity
        so the server re-offers the very same address with a new token.
        """
        target = target or ("127.0.0.1", 67)
        with self._lock:
            mac = mac or random_mac()
            first = self._discover_locked(mac, target, requested_ip or None, timeout)
            if not first["offers"]:
                return {"ok": False, "stage": "DISCOVER-1", "mac": mac,
                        "first": first}
            r1 = self.rounds[-1]
            second = self._discover_locked(mac, target, None, timeout)
            if not second["offers"]:
                return {"ok": False, "stage": "DISCOVER-2", "mac": mac,
                        "first": first, "second": second}
            r2 = self.rounds[-1]
            o1, o2 = r1["offers"][0], r2["offers"][0]
            ip1, ip2 = o1["detail"]["yiaddr"], o2["detail"]["yiaddr"]
            t1 = o1["detail"]["offer_token"]
            t2 = o2["detail"]["offer_token"]

            # Old REQUEST: transaction xid + token of OFFER #1.
            old_req, old_replies = self._send_request_for_offer(r1, o1)
            old_result = {"request_packet": old_req, "replies": old_replies,
                          "verdict": self._verdict(old_replies),
                          "acked": any(r["type"] == "ACK" for r in old_replies)}

            # Fresh REQUEST: transaction xid + token of OFFER #2.
            new_req, new_replies = self._send_request_for_offer(r2, o2)
            new_result = {"request_packet": new_req, "replies": new_replies,
                          "verdict": self._verdict(new_replies),
                          "acked": any(r["type"] == "ACK" for r in new_replies)}

            correct = (not old_result["acked"]) and new_result["acked"] \
                and ip1 == ip2 and t1 and t2 and t1 != t2
            return {
                "ok": correct,
                "mac": mac,
                "same_ip": ip1 == ip2,
                "ip": ip2,
                "token_changed": t1 != t2,
                "token_old": t1, "token_new": t2,
                "rounds": [first, second],
                "stale_request": old_result,
                "fresh_request": new_result,
                "verdict": ("旧 REQUEST 被拒(NAK)、新 REQUEST 确认(ACK) — 符合要求"
                            if correct else "演练结果不符合预期，请看报文"),
            }
