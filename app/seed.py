"""Seed the initial lab state.

Old server owns two /28 ranges with a few active leases and one outstanding
OFFER; the new server starts with empty ranges it will take over. The
``10.10.20.32/28`` segment is the *留守段* that stays on the old server and is
given a repair-terminal reservation (4 slots + two registered MACs) so the
reservation feature is visible immediately.

Idempotent and non-clobbering: ranges are inserted only when unknown and the
MAC registry uses INSERT OR IGNORE, so re-running the seed on container
restart never resets the operator's reserved count or MAC list.
"""
from __future__ import annotations

import secrets
import time

from .config import Config
from .storage import Store

HANDOVER_RANGE = "10.10.20.16/28"   # .17 - .30, handed over in the demo
OUTSIDE_RANGE = "10.10.20.32/28"    # .33 - .46, stays on the old server
RESERVED_COUNT = 4
RESERVED_MACS = [
    ("02:00:00:00:00:91", "抢修终端-A（集中装机备用）"),
    ("02:00:00:00:00:92", "抢修终端-B（集中装机备用）"),
]


def seed(cfg: Config) -> None:
    store = Store(cfg.db_path)
    now = time.time()
    if cfg.role == "old":
        # ensure_* only inserts defaults for a brand-new database; it never
        # overwrites persisted owner/pause/reservation settings.
        store.ensure_range(HANDOVER_RANGE, "old", paused=False)
        store.ensure_range(OUTSIDE_RANGE, "old", paused=False,
                           reserved_count=RESERVED_COUNT)
        for mac, label in RESERVED_MACS:
            store.add_reserved_mac(OUTSIDE_RANGE, mac, label)
        demo_leases = [
            # (ip, mac, state, ttl_seconds)
            ("10.10.20.20", "02:00:00:00:00:20", "leased", 2400),
            ("10.10.20.21", "02:00:00:00:00:21", "leased", 1800),
            ("10.10.20.22", "02:00:00:00:00:22", "leased", 600),
            ("10.10.20.33", "02:00:00:00:00:33", "leased", 3000),
            ("10.10.20.34", "02:00:00:00:00:34", "leased", 1200),
        ]
        for ip, mac, state, ttl in demo_leases:
            if not store.get_lease_by_ip(ip):
                store.upsert_lease(ip, mac, state, offered_at=now,
                                   expires_at=now + ttl, xid=None)
        # an outstanding OFFER (a late REQUEST may target it); it carries the
        # same token/deadline machinery as offers issued by the engine.
        if not store.get_lease_by_ip("10.10.20.23"):
            store.upsert_lease(
                "10.10.20.23", "02:00:00:00:00:23", "offered",
                offered_at=now, expires_at=None, xid=None,
                offer_token=secrets.token_hex(16),
                offer_deadline=now + cfg.offer_ttl)
        store.add_event("api", "SEED",
                        "initial old-side ranges, leases and repair reservation "
                        f"(reserved={RESERVED_COUNT} on {OUTSIDE_RANGE})")
    else:
        # New side has no owned range yet; ranges appear as it takes over.
        store.add_event("api", "SEED", "new side ready, no ranges owned yet")
    store.close()


if __name__ == "__main__":
    seed(Config())
