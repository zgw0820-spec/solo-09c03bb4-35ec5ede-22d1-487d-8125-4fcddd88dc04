"""Repair-terminal reservation policy for the old server's retained segment.

The operator keeps a *留守段* (a segment that stays on the old DHCP server
during migration) and reserves ``reserved_count`` addresses for emergency
repair terminals. Only MACs explicitly registered for the segment may consume
the reserved slots; ordinary terminals may only be offered an address when,
*after* the OFFER occupies its candidate slot, at least ``reserved_count``
addresses are still free.

Occupancy counts both valid leases and OFFERs that have not timed out --
expired leases no longer occupy an address, and expired offers are deleted
by the server sweep so their addresses return to the pool.
"""
from __future__ import annotations

import re
import time
from typing import Any

from . import protocol as proto
from .storage import Store

_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5}$")


class ReservationError(ValueError):
    """Raised when a reservation setting cannot be saved."""


def normalize_mac(value: str) -> str:
    """Normalize a MAC to lowercase ``xx:xx:xx:xx:xx:xx``; reject garbage."""
    if not isinstance(value, str):
        raise ValueError("MAC must be a string")
    mac = value.strip().replace("-", ":").lower()
    if not _MAC_RE.match(mac):
        raise ValueError(f"invalid MAC address: {value!r}")
    return mac


def registered_mac_set(store: Store, cidr: str) -> set[str]:
    return {r["mac"] for r in store.list_reserved_macs(cidr)}


def is_repair_mac(mac: str, registered: set[str]) -> bool:
    try:
        return normalize_mac(mac) in registered
    except ValueError:
        return False


def ordinary_offer_allowed(free_after_offer: int, reserved_count: int) -> bool:
    """Floor for an ordinary (non-registered) terminal.

    After the new OFFER takes one address, at least ``reserved_count``
    addresses must remain unoccupied for the repair pool.
    """
    if reserved_count <= 0:
        return True
    return free_after_offer >= reserved_count


def segment_host_ips(cidr: str) -> list[str]:
    first, last = proto.cidr_hosts(cidr)
    return [proto.int_to_ip(v) for v in range(first, last + 1)]


def offer_deadline(row: Any, offer_ttl: int, now: float) -> float:
    """Absolute confirmation deadline of an offer row (original TTL kept)."""
    deadline = row["offer_deadline"] if "offer_deadline" in row.keys() else None
    if deadline is not None:
        return float(deadline)
    offered_at = row["offered_at"] if "offered_at" in row.keys() else None
    return float(offered_at or now) + offer_ttl


def live_occupancy(store: Store, cidr: str, now: float | None = None,
                   offer_ttl: int = 30) -> tuple[set[str], dict[str, Any]]:
    """Return (occupied IP set, lease rows) for live leases + live offers."""
    now = now if now is not None else time.time()
    hosts = set(segment_host_ips(cidr))
    occupied: set[str] = set()
    rows: dict[str, Any] = {}
    for lease in store.list_leases():
        ip = lease["ip"]
        if ip not in hosts:
            continue
        if lease["state"] == "leased":
            expires = lease["expires_at"]
            if expires is None or float(expires) > now:
                occupied.add(ip)
                rows[ip] = lease
        elif lease["state"] == "offered":
            if offer_deadline(lease, offer_ttl, now) > now:
                occupied.add(ip)
                rows[ip] = lease
    return occupied, rows


def segment_status(store: Store, cidr: str, now: float | None = None,
                   offer_ttl: int = 30) -> dict[str, Any]:
    """Full per-address slot view used by the web panel and save checks."""
    now = now if now is not None else time.time()
    row = store.get_range(cidr)
    hosts = segment_host_ips(cidr)
    host_set = set(hosts)
    lease_by_ip = {l["ip"]: l for l in store.list_leases()}
    mac_rows = store.list_reserved_macs(cidr)
    registered = {r["mac"] for r in mac_rows}

    slots: list[dict[str, Any]] = []
    leased_count = offer_count = 0
    for ip in hosts:
        lease = lease_by_ip.get(ip)
        slot: dict[str, Any] = {
            "ip": ip, "status": "free", "mac": None,
            "remaining": None, "offer_remaining": None,
            "repair_mac": False, "state": None,
        }
        if lease is not None and lease["state"] == "leased":
            expires = lease["expires_at"]
            if expires is None or float(expires) > now:
                slot.update(status="leased", state="leased", mac=lease["mac"],
                            remaining=(max(0, int(float(expires) - now))
                                       if expires is not None else None),
                            repair_mac=lease["mac"] in registered)
                leased_count += 1
        elif lease is not None and lease["state"] == "offered":
            deadline = offer_deadline(lease, offer_ttl, now)
            if deadline > now:
                slot.update(status="offered", state="offered", mac=lease["mac"],
                            offer_remaining=max(0, int(deadline - now)),
                            repair_mac=lease["mac"] in registered)
                offer_count += 1
        slots.append(slot)

    occupied_count = leased_count + offer_count
    return {
        "cidr": cidr,
        "exists": row is not None,
        "owner": row["owner"] if row else None,
        "paused": bool(row["paused"]) if row else False,
        "reserved_count": int(row["reserved_count"]) if row and "reserved_count" in row.keys() else 0,
        "hosts_total": len(hosts),
        "leased_count": leased_count,
        "offer_count": offer_count,
        "occupied_count": occupied_count,
        "free_count": len(hosts) - occupied_count,
        "reserved_macs": [dict(r) for r in mac_rows],
        "slots": slots,
        "now": now,
    }


def validate_reserved_count(store: Store, cidr: str, count: int,
                            offer_ttl: int = 30) -> dict[str, Any]:
    """Validate a raise of the reservation count against current free slots.

    Returns the current status; raises ReservationError (with the original
    setting intact) when the requested count cannot be backed by free slots.
    """
    if count < 0:
        raise ReservationError("保留数不能为负数")
    status = segment_status(store, cidr, offer_ttl=offer_ttl)
    if count > status["hosts_total"]:
        raise ReservationError(
            f"保留数 {count} 超过段内主机地址总数 {status['hosts_total']}")
    if count > status["free_count"]:
        raise ReservationError(
            f"空位不足：{cidr} 当前可用空位 {status['free_count']} 个"
            f"（有效租约 {status['leased_count']}、未超时 Offer {status['offer_count']}），"
            f"无法把保留数设置为 {count}；已沿用原保留数 {status['reserved_count']}")
    return status
