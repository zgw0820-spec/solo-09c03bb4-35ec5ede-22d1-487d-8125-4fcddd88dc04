"""DHCPv4 UDP engine + message handling for one migration-side instance.

The same code runs on both the old and the new server; behaviour is driven by
the range ownership and handover state persisted in SQLite.
"""
from __future__ import annotations

import secrets
import socket
import threading
import time

from . import protocol as p
from . import reservation as resv
from .config import Config
from .storage import Store

LEASED, OFFERED = "leased", "offered"
OWNER_OLD, OWNER_NEW, OWNER_PENDING = "old", "new", "pending"
SWEEP_INTERVAL = 1.0


class DHCPServer:
    def __init__(self, cfg: Config, store: Store):
        self.cfg = cfg
        self.store = store
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._sweep_thread: threading.Thread | None = None
        self._stop = threading.Event()

    # ---- lifecycle ------------------------------------------------------
    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind((self.cfg.bind_host, self.cfg.dhcp_port))
        sock.settimeout(0.5)
        self._sock = sock
        self._thread = threading.Thread(
            target=self._loop, name=f"dhcp-{self.cfg.role}-udp", daemon=True
        )
        self._thread.start()
        self._sweep_thread = threading.Thread(
            target=self._sweep_loop, name=f"dhcp-{self.cfg.role}-sweep", daemon=True
        )
        self._sweep_thread.start()
        self.store.add_event("api", "boot",
                             f"{self.cfg.role} DHCP listening on UDP/{self.cfg.dhcp_port}")

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self._sweep_thread:
            self._sweep_thread.join(timeout=2)
        if self._sock:
            self._sock.close()
            self._sock = None

    def _sweep_loop(self) -> None:
        """Release unconfirmed offers as soon as their original deadline
        passes; valid leases keep occupying their address until expiry."""
        while not self._stop.wait(SWEEP_INTERVAL):
            try:
                released = self.store.expire_offers(self.cfg.offer_ttl)
                for item in released:
                    self.store.add_event(
                        "api", "OFFER-EXPIRE",
                        f"{item['ip']} mac={item['mac']} unconfirmed OFFER "
                        f"timed out; address released")
            except Exception as exc:  # never let the sweeper die
                self.store.add_event("api", "SWEEP-ERROR", str(exc))

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                pkt = p.parse_packet(data)
            except ValueError:
                self.store.add_event("recv", "MALFORMED", f"from {addr[0]}")
                continue
            if pkt.op != p.BOOTREQUEST:
                continue
            self._dispatch(pkt, addr)

    # ---- helpers --------------------------------------------------------
    def _log_recv(self, pkt: p.DHCPPacket, addr: tuple) -> None:
        name = p.MSG_NAMES.get(pkt.msg_type or 0, str(pkt.msg_type))
        self.store.add_event(
            "recv", name,
            f"from {addr[0]} mac={pkt.chaddr.hex(':')} ci={pkt.ciaddr} "
            f"req={pkt.requested_ip or '-'} sid={pkt.server_id or '-'} xid={pkt.xid:#x}"
        )

    def _send(self, reply: p.DHCPPacket, addr: tuple) -> None:
        data = reply.encode()
        if self.cfg.unicast_reply or reply.ciaddr != "0.0.0.0":
            target = (addr[0], 68 if addr[1] == 67 else addr[1])
            self._sock.sendto(data, target)
        elif reply.flags & p.BROADCAST_FLAG or not self.cfg.unicast_reply:
            self._sock.sendto(data, (self.cfg.broadcast, 68))
        else:
            self._sock.sendto(data, (addr[0], 68))
        name = p.MSG_NAMES.get(reply.msg_type or 0, str(reply.msg_type))
        self.store.add_event(
            "send", name,
            f"yi={reply.yiaddr} to mac={reply.chaddr.hex(':')} xid={reply.xid:#x}"
        )

    def _nak(self, pkt: p.DHCPPacket, addr: tuple, reason: str) -> None:
        self.store.add_event("send", "NAK", f"reason={reason} xid={pkt.xid:#x}")
        reply = p.DHCPPacket(
            op=p.BOOTREPLY, htype=pkt.htype, hlen=pkt.hlen, xid=pkt.xid,
            flags=pkt.flags, chaddr=pkt.chaddr, giaddr=pkt.giaddr,
            options=dict([p.opt_msg_type(p.NAK), p.opt_server_id(self.cfg.server_id)]),
        )
        self._send(reply, addr)

    def _base_reply_opts(self, lease_seconds: int) -> dict[int, bytes]:
        return dict([
            p.opt_msg_type(p.ACK),
            p.opt_server_id(self.cfg.server_id),
            p.opt_lease_time(lease_seconds),
            p.opt_simple(p.OPT_SUBNET_MASK, p._ip_bytes(self.cfg.subnet_mask)),
            p.opt_simple(p.OPT_ROUTER, p._ip_bytes(self.cfg.router)),
            p.opt_simple(p.OPT_DNS, p._ip_bytes(self.cfg.dns)),
            p.opt_simple(p.OPT_BROADCAST, p._ip_bytes(self.cfg.broadcast)),
        ])

    def _range_of(self, ip: str) -> str | None:
        for row in self.store.list_ranges():
            if p.in_cidr(ip, row["cidr"]):
                return row["cidr"]
        return None

    def _owns_now(self, cidr: str | None) -> bool:
        if not cidr:
            return False
        row = self.store.get_range(cidr)
        return bool(row and row["owner"] == self.cfg.role)

    def _find_cidr(self, cidr: str) -> object | None:
        return self.store.get_range(cidr)

    # ---- allocation -----------------------------------------------------
    def _pick_ip(self, cidr: str, occupied: set[str],
                 wanted_hint: str | None = None) -> str | None:
        """Choose a free IP inside an owned range for a fresh DISCOVER.

        ``occupied`` is the live occupancy set (valid leases + unexpired
        offers); expired rows are therefore reusable.
        """
        first, last = p.cidr_hosts(cidr)
        # 1) explicit requested IP (already vetted against pause/ownership)
        if wanted_hint and wanted_hint not in occupied and p.in_cidr(wanted_hint, cidr):
            return wanted_hint
        # 2) first free address in the range
        for value in range(first, last + 1):
            ip = p.int_to_ip(value)
            if ip not in occupied:
                return ip
        return None

    def _allocate_from_range(self, pkt: p.DHCPPacket, addr: tuple,
                             row, wanted: str | None) -> bool:
        """Pick + gate + OFFER for one active range. Returns True if an
        OFFER was actually sent."""
        cidr = row["cidr"]
        now = time.time()
        mac = pkt.chaddr.hex(":")
        occupied, _rows = resv.live_occupancy(
            self.store, cidr, now=now, offer_ttl=self.cfg.offer_ttl)
        ip = self._pick_ip(cidr, occupied, wanted_hint=wanted)
        if ip is None:
            return False
        reserved_count = int(row["reserved_count"]) if "reserved_count" in row.keys() else 0
        if reserved_count > 0:
            registered = resv.registered_mac_set(self.store, cidr)
            repair = resv.is_repair_mac(mac, registered)
            if not repair:
                # The new OFFER occupies the candidate immediately; count the
                # slots still free after that.
                first, last = p.cidr_hosts(cidr)
                hosts_total = last - first + 1
                free_after = hosts_total - len(occupied | {ip})
                if not resv.ordinary_offer_allowed(free_after, reserved_count):
                    self.store.add_event(
                        "api", "RESERVE-BLOCK",
                        f"cidr={cidr} mac={mac} candidate={ip} "
                        f"free_after_offer={free_after} reserved={reserved_count} "
                        f"-> ordinary terminal denied; repair MACs only")
                    return False
        self._offer(pkt, addr, ip)
        return True

    # ---- dispatch -------------------------------------------------------
    def _dispatch(self, pkt: p.DHCPPacket, addr: tuple) -> None:
        self._log_recv(pkt, addr)
        mtype = pkt.msg_type
        if mtype == p.DISCOVER:
            self._handle_discover(pkt, addr)
        elif mtype == p.REQUEST:
            self._handle_request(pkt, addr)
        elif mtype == p.DECLINE:
            self._handle_decline(pkt, addr)
        elif mtype == p.RELEASE:
            self._handle_release(pkt, addr)
        elif mtype == p.INFORM:
            self._handle_inform(pkt, addr)

    def _handle_discover(self, pkt: p.DHCPPacket, addr: tuple) -> None:
        mac = pkt.chaddr.hex(":")
        # A DISCOVER that explicitly asks for an address inside a paused range
        # must not be served with that range, even via the requested-IP path.
        wanted = pkt.requested_ip
        if wanted:
            wanted_cidr = self._range_of(wanted)
            if wanted_cidr:
                wrow = self.store.get_range(wanted_cidr)
                if wrow and (wrow["paused"] or wrow["owner"] not in
                             (self.cfg.role, OWNER_PENDING)):
                    self.store.add_event(
                        "api", "SILENT",
                        f"requested {wanted} in paused/non-owned range {wanted_cidr}")
                    wanted = None
        # Existing active lease for this MAC: always re-offer its address as
        # long as this instance still owns (or temporarily holds) the range.
        existing = self.store.get_lease_by_mac(mac)
        if existing:
            cidr = self._range_of(existing["ip"])
            row = self.store.get_range(cidr) if cidr else None
            if row and row["owner"] in (self.cfg.role, OWNER_PENDING):
                self._offer(pkt, addr, existing["ip"], renew=True)
                return
        # A live OFFER already outstanding for this MAC (e.g. the stepwise
        # panel issuing a second DISCOVER): re-offer the SAME address with a
        # fresh token/deadline. This is what makes the stale-REQUEST scenario
        # possible -- same IP + same MAC, but a new Offer identity.
        pending_offer = self.store.get_offer_by_mac(mac)
        if pending_offer:
            deadline = resv.offer_deadline(
                pending_offer, self.cfg.offer_ttl, time.time())
            cidr = self._range_of(pending_offer["ip"])
            row = self.store.get_range(cidr) if cidr else None
            if deadline > time.time() and row and row["owner"] in \
                    (self.cfg.role, OWNER_PENDING):
                self._offer(pkt, addr, pending_offer["ip"])
                return
        # Fresh allocation over owned, non-paused ranges.
        active = [r for r in self.store.list_ranges()
                  if r["owner"] == self.cfg.role and not r["paused"]]
        # Prefer the range that holds an explicit requested IP.
        wanted_row = next(
            (r for r in active if wanted and p.in_cidr(wanted, r["cidr"])),
            None)
        if wanted_row and self._allocate_from_range(pkt, addr, wanted_row, wanted):
            return
        # Then the first admissible address across the other active ranges.
        # The hinted range was already tried; its failure was exhaustion or
        # the count-based reservation floor, which applies to every candidate
        # in that segment, so there is no point retrying it without the hint.
        for row in active:
            if wanted_row is not None and row["cidr"] == wanted_row["cidr"]:
                continue
            if self._allocate_from_range(pkt, addr, row, None):
                return
        self.store.add_event(
            "api", "SILENT",
            f"no offer available for mac={mac} (paused/handed over/"
            f"reservation floor/exhausted)")

    def _offer(self, pkt: p.DHCPPacket, addr: tuple, ip: str,
               renew: bool = False) -> None:
        now = time.time()
        existing = self.store.get_lease_by_ip(ip)
        mac = pkt.chaddr.hex(":")
        if existing and existing["state"] == LEASED and existing["mac"] != mac:
            expires = existing["expires_at"]
            if expires is None or float(expires) > now:
                self.store.add_event("api", "CONFLICT",
                                     f"{ip} still owned by {existing['mac']}")
                return
            # Expired lease row is reclaimable: fall through and overwrite.
        token = secrets.token_hex(16)
        deadline = now + self.cfg.offer_ttl
        self.store.upsert_lease(
            ip, mac, OFFERED, offered_at=now,
            expires_at=existing["expires_at"] if existing and existing["state"] == LEASED else None,
            xid=pkt.xid, imported=bool(existing and existing["imported"]),
            offer_token=token, offer_deadline=deadline,
        )
        lease_seconds = self._remaining(existing, now) if existing else self.cfg.lease_seconds
        reply = p.DHCPPacket(
            op=p.BOOTREPLY, htype=pkt.htype, hlen=pkt.hlen, xid=pkt.xid,
            flags=pkt.flags, yiaddr=ip, chaddr=pkt.chaddr,
            siaddr=self.cfg.server_id, giaddr=pkt.giaddr,
            options=self._base_reply_opts(lease_seconds)
            | dict([p.opt_msg_type(p.OFFER),
                    (p.OPT_OFFER_TOKEN, bytes.fromhex(token))]),
        )
        self.store.add_event(
            "send", "OFFER",
            f"yi={ip} mac={mac} renew={renew} xid={pkt.xid:#x} "
            f"token={token[:8]}… offer_ttl={self.cfg.offer_ttl}s"
        )
        self._send(reply, addr)

    def _remaining(self, lease_row, now: float) -> int:
        if lease_row and lease_row["expires_at"]:
            return max(1, int(lease_row["expires_at"] - now))
        return self.cfg.lease_seconds

    def _handle_request(self, pkt: p.DHCPPacket, addr: tuple) -> None:
        mac = pkt.chaddr.hex(":")
        sid = pkt.server_id
        selected = sid is not None                 # selecting/init-reboot
        # Another server was selected: stay silent per RFC 2131 §4.3.2.
        if selected and sid != self.cfg.server_id:
            self.store.add_event("api", "IGNORE",
                                 f"REQUEST selected other server {sid}")
            return

        if selected:
            target_ip = pkt.requested_ip
        elif pkt.ciaddr != "0.0.0.0":
            target_ip = pkt.ciaddr                # renew/rebind
        else:
            target_ip = pkt.requested_ip          # init-reboot w/o SID

        if not target_ip:
            self._nak(pkt, addr, "no requested address")
            return

        cidr = self._range_of(target_ip)
        lease = self.store.get_lease_by_ip(target_ip)

        # ---- Handover guard: this instance must not (re)ack the address --
        if cidr and not self._owns_now(cidr):
            row = self.store.get_range(cidr)
            self._nak(pkt, addr,
                      f"range {cidr} owner={row['owner']} (handed over/pending)")
            return
        if not cidr and self.cfg.role == OWNER_NEW:
            self._nak(pkt, addr, "address outside new-server scope")
            return

        if selected:
            # Must match a live OFFER we made to this MAC.
            if not lease or lease["state"] != OFFERED or lease["mac"] != mac:
                self._nak(pkt, addr, "no matching offer")
                return
            now = time.time()
            deadline = resv.offer_deadline(lease, self.cfg.offer_ttl, now)
            if deadline <= now:
                self.store.delete_lease(target_ip)
                self.store.add_event("api", "OFFER-EXPIRE",
                                     f"{target_ip} mac={mac} offer expired before REQUEST")
                self._nak(pkt, addr, "offer expired")
                return
            expected_token = lease["offer_token"] if "offer_token" in lease.keys() else None
            if expected_token:
                got_token = pkt.options.get(p.OPT_OFFER_TOKEN)
                # Only token-bearing REQUESTs are bound to a specific Offer
                # generation. The lab's stepwise client always echoes the
                # option; a standard client that omits this private option
                # falls back to the offer/MAC/deadline checks above.
                if got_token is not None and got_token.hex() != expected_token:
                    # The REQUEST carries an old offer's token while the row
                    # now holds a newer OFFER (same IP/MAC, new nonce). It
                    # must never confirm the new Offer.
                    self.store.add_event(
                        "api", "STALE-REQUEST",
                        f"{target_ip} mac={mac} offer token mismatch: "
                        f"old REQUEST cannot confirm current Offer")
                    self._nak(pkt, addr, "stale offer token / offer superseded")
                    return
            if lease["imported"] and lease["expires_at"]:
                # Imported lease: keep the ORIGINAL expiry, no extension.
                expires = lease["expires_at"]
            else:
                expires = now + self.cfg.lease_seconds
            if not self.store.confirm_offer(target_ip, expires, pkt.xid):
                # The OFFER was swept/released between validation and commit.
                self.store.add_event("api", "OFFER-EXPIRE",
                                     f"{target_ip} mac={mac} offer released "
                                     f"before REQUEST commit")
                self._nak(pkt, addr, "offer expired")
                return
            self._ack(pkt, addr, target_ip, self._remaining(
                self.store.get_lease_by_ip(target_ip), now))
            return

        # Renewal / rebind (no SID): only our own active lease qualifies.
        if not lease or lease["state"] != LEASED or lease["mac"] != mac:
            self._nak(pkt, addr, "unknown lease for renewal")
            return
        if lease["imported"] and lease["expires_at"]:
            expires = lease["expires_at"]          # original expiry preserved
        else:
            expires = time.time() + self.cfg.lease_seconds
        self.store.set_lease_state(target_ip, LEASED,
                                   expires_at=expires, xid=pkt.xid)
        now = time.time()
        self._ack(pkt, addr, target_ip,
                  self._remaining(self.store.get_lease_by_ip(target_ip), now))

    def _ack(self, pkt: p.DHCPPacket, addr: tuple, ip: str,
             lease_seconds: int) -> None:
        reply = p.DHCPPacket(
            op=p.BOOTREPLY, htype=pkt.htype, hlen=pkt.hlen, xid=pkt.xid,
            flags=pkt.flags, yiaddr=ip, chaddr=pkt.chaddr,
            ciaddr=pkt.ciaddr, siaddr=self.cfg.server_id, giaddr=pkt.giaddr,
            options=self._base_reply_opts(lease_seconds),
        )
        self.store.add_event(
            "send", "ACK", f"yi={ip} mac={pkt.chaddr.hex(':')} ttl={lease_seconds}s"
        )
        self._send(reply, addr)

    def _handle_decline(self, pkt: p.DHCPPacket, addr: tuple) -> None:
        ip = pkt.requested_ip
        lease = self.store.get_lease_by_ip(ip) if ip else None
        if lease and lease["mac"] == pkt.chaddr.hex(":"):
            self.store.delete_lease(ip)
            self.store.add_event("api", "DECLINE", f"freed {ip}")

    def _handle_release(self, pkt: p.DHCPPacket, addr: tuple) -> None:
        lease = self.store.get_lease_by_ip(pkt.ciaddr)
        if lease and lease["mac"] == pkt.chaddr.hex(":"):
            self.store.delete_lease(pkt.ciaddr)
            self.store.add_event("api", "RELEASE", f"freed {pkt.ciaddr}")

    def _handle_inform(self, pkt: p.DHCPPacket, addr: tuple) -> None:
        reply = p.DHCPPacket(
            op=p.BOOTREPLY, htype=pkt.htype, hlen=pkt.hlen, xid=pkt.xid,
            flags=pkt.flags, ciaddr=pkt.ciaddr, chaddr=pkt.chaddr,
            giaddr=pkt.giaddr,
            options=self._base_reply_opts(self.cfg.lease_seconds)
            | dict([p.opt_msg_type(p.ACK)]),
        )
        self._send(reply, addr)
