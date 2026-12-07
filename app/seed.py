"""Seed the initial lab state.

Old server owns two /28 ranges with a few active leases and one outstanding
OFFER; the new server starts with empty ranges it will take over. Idempotent:
existing rows are not overwritten.
"""
from __future__ import annotations

import time

from .config import Config
from .storage import Store

HANDOVER_RANGE = "10.10.20.16/28"   # .17 - .30
OUTSIDE_RANGE = "10.10.20.32/28"    # .33 - .46, stays on the old server


def seed(cfg: Config) -> None:
    store = Store(cfg.db_path)
    now = time.time()
    if cfg.role == "old":
        store.upsert_range(HANDOVER_RANGE, "old", paused=False)
        store.upsert_range(OUTSIDE_RANGE, "old", paused=False)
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
        # an outstanding OFFER (a late REQUEST may target it)
        if not store.get_lease_by_ip("10.10.20.23"):
            store.upsert_lease("10.10.20.23", "02:00:00:00:00:23",
                               "offered", offered_at=now,
                               expires_at=now + cfg.offer_ttl, xid=None)
        store.add_event("api", "SEED", "initial old-side ranges and leases")
    else:
        # New side has no owned range yet; ranges appear as it takes over.
        store.add_event("api", "SEED", "new side ready, no ranges owned yet")
    store.close()


if __name__ == "__main__":
    seed(Config())
