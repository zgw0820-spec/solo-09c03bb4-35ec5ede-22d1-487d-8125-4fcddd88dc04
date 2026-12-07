"""SQLite-backed durable storage for one DHCPv4 server instance.

Holds leases, address ranges, the handover job state machine and a ring of
audit events. One connection per server, guarded by a process-wide lock so the
UDP worker thread and the FastAPI handlers never race.
"""
from __future__ import annotations

import sqlite3
import threading
import time
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS leases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL UNIQUE,
    mac TEXT NOT NULL,
    state TEXT NOT NULL,                 -- leased | offered
    offered_at REAL,
    expires_at REAL,
    offer_token TEXT,                    -- per-OFFER nonce (option 224), hex
    offer_deadline REAL,                 -- absolute time the OFFER stays confirmable
    xid INTEGER,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    imported INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_leases_mac ON leases(mac);
CREATE INDEX IF NOT EXISTS idx_leases_state ON leases(state);

CREATE TABLE IF NOT EXISTS ranges (
    cidr TEXT PRIMARY KEY,
    owner TEXT NOT NULL,                 -- old | new | pending
    paused INTEGER NOT NULL DEFAULT 0,
    reserved_count INTEGER NOT NULL DEFAULT 0,  -- repair-terminal slots kept free
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS reserved_macs (
    cidr TEXT NOT NULL,
    mac TEXT NOT NULL,                   -- normalized lowercase xx:xx:...
    label TEXT,
    created_at REAL NOT NULL,
    PRIMARY KEY (cidr, mac)
);

CREATE TABLE IF NOT EXISTS handover_jobs (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cidr TEXT NOT NULL,
    status TEXT NOT NULL,                -- running | interrupted | done
    fail_after INTEGER,
    confirmed_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS handover_entries (
    job_id INTEGER NOT NULL,
    ip TEXT NOT NULL,
    state TEXT NOT NULL,                 -- pending | marked | confirmed | failed | free
    detail TEXT,
    updated_at REAL NOT NULL,
    PRIMARY KEY (job_id, ip)
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    direction TEXT NOT NULL,             -- recv | send | api | handover
    kind TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._migrate()
        self._conn.commit()

    def _migrate(self) -> None:
        """Add columns introduced after the first archive release."""
        range_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(ranges)")}
        if "reserved_count" not in range_cols:
            self._conn.execute(
                "ALTER TABLE ranges ADD COLUMN reserved_count INTEGER NOT NULL DEFAULT 0")
        lease_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(leases)")}
        if "offer_token" not in lease_cols:
            self._conn.execute("ALTER TABLE leases ADD COLUMN offer_token TEXT")
        if "offer_deadline" not in lease_cols:
            self._conn.execute("ALTER TABLE leases ADD COLUMN offer_deadline REAL")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ---- generic --------------------------------------------------------
    @property
    def lock(self) -> threading.RLock:
        return self._lock

    def query(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def query_one(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, args).fetchone()

    def execute(self, sql: str, args: tuple = ()) -> None:
        with self._lock:
            self._conn.execute(sql, args)
            self._conn.commit()

    # ---- events ---------------------------------------------------------
    def add_event(self, direction: str, kind: str, detail: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO events(ts, direction, kind, detail) VALUES (?,?,?,?)",
                (time.time(), direction, kind, detail),
            )
            self._conn.execute(
                "DELETE FROM events WHERE id NOT IN "
                "(SELECT id FROM events ORDER BY id DESC LIMIT 500)"
            )
            self._conn.commit()

    def list_events(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.query(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (int(limit),)
        )
        return [dict(r) for r in rows]

    # ---- ranges ---------------------------------------------------------
    def upsert_range(self, cidr: str, owner: str, paused: bool = False) -> None:
        self.execute(
            "INSERT INTO ranges(cidr, owner, paused, updated_at) VALUES (?,?,?,?) "
            "ON CONFLICT(cidr) DO UPDATE SET owner=excluded.owner, "
            "paused=excluded.paused, updated_at=excluded.updated_at",
            (cidr, owner, 1 if paused else 0, time.time()),
        )

    def ensure_range(self, cidr: str, owner: str, paused: bool = False,
                     reserved_count: int = 0) -> None:
        """Insert demo range defaults only when the segment is unknown.

        Unlike upsert_range this never overwrites operator settings (owner,
        pause flag or reservation count) on container restart / re-seed.
        """
        self.execute(
            "INSERT INTO ranges(cidr, owner, paused, reserved_count, updated_at) "
            "VALUES (?,?,?,?,?) ON CONFLICT(cidr) DO NOTHING",
            (cidr, owner, 1 if paused else 0, int(reserved_count), time.time()),
        )

    def set_reserved_count(self, cidr: str, count: int) -> None:
        self.execute(
            "UPDATE ranges SET reserved_count=?, updated_at=? WHERE cidr=?",
            (int(count), time.time(), cidr),
        )

    def get_range(self, cidr: str) -> sqlite3.Row | None:
        return self.query_one("SELECT * FROM ranges WHERE cidr=?", (cidr,))

    def list_ranges(self) -> list[sqlite3.Row]:
        return self.query("SELECT * FROM ranges ORDER BY cidr")

    def range_owner(self, cidr: str) -> str | None:
        row = self.get_range(cidr)
        return row["owner"] if row else None

    def range_paused(self, cidr: str) -> bool:
        row = self.get_range(cidr)
        return bool(row and row["paused"])

    def set_range_paused(self, cidr: str, paused: bool) -> None:
        self.execute(
            "UPDATE ranges SET paused=?, updated_at=? WHERE cidr=?",
            (1 if paused else 0, time.time(), cidr),
        )

    def set_range_owner(self, cidr: str, owner: str) -> None:
        self.execute(
            "UPDATE ranges SET owner=?, updated_at=? WHERE cidr=?",
            (owner, time.time(), cidr),
        )

    # ---- repair-terminal MAC registry -----------------------------------
    def add_reserved_mac(self, cidr: str, mac: str, label: str | None = None) -> None:
        self.execute(
            "INSERT OR IGNORE INTO reserved_macs(cidr, mac, label, created_at) "
            "VALUES (?,?,?,?)",
            (cidr, mac, label, time.time()),
        )

    def remove_reserved_mac(self, cidr: str, mac: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM reserved_macs WHERE cidr=? AND mac=?", (cidr, mac))
            self._conn.commit()
            return cur.rowcount > 0

    def list_reserved_macs(self, cidr: str | None = None) -> list[sqlite3.Row]:
        if cidr:
            return self.query(
                "SELECT * FROM reserved_macs WHERE cidr=? ORDER BY created_at, mac",
                (cidr,))
        return self.query("SELECT * FROM reserved_macs ORDER BY cidr, created_at, mac")

    # ---- leases ---------------------------------------------------------
    def get_lease_by_ip(self, ip: str) -> sqlite3.Row | None:
        return self.query_one("SELECT * FROM leases WHERE ip=?", (ip,))

    def get_lease_by_mac(self, mac: str) -> sqlite3.Row | None:
        return self.query_one(
            "SELECT * FROM leases WHERE mac=? AND state='leased' "
            "ORDER BY updated_at DESC LIMIT 1", (mac,)
        )

    def get_offer_by_mac(self, mac: str) -> sqlite3.Row | None:
        return self.query_one(
            "SELECT * FROM leases WHERE mac=? AND state='offered' "
            "ORDER BY updated_at DESC LIMIT 1", (mac,)
        )

    def list_leases(self) -> list[sqlite3.Row]:
        return self.query("SELECT * FROM leases ORDER BY ip")

    def upsert_lease(self, ip: str, mac: str, state: str,
                     offered_at: float | None, expires_at: float | None,
                     xid: int | None, imported: bool = False,
                     offer_token: str | None = None,
                     offer_deadline: float | None = None) -> None:
        now = time.time()
        self.execute(
            "INSERT INTO leases(ip, mac, state, offered_at, expires_at, "
            "offer_token, offer_deadline, xid, created_at, updated_at, imported) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET mac=excluded.mac, state=excluded.state, "
            "offered_at=excluded.offered_at, expires_at=excluded.expires_at, "
            "offer_token=excluded.offer_token, "
            "offer_deadline=excluded.offer_deadline, xid=excluded.xid, "
            "updated_at=excluded.updated_at, imported=excluded.imported",
            (ip, mac, state, offered_at, expires_at, offer_token, offer_deadline,
             xid, now, now, 1 if imported else 0),
        )

    def set_lease_state(self, ip: str, state: str,
                        expires_at: float | None = None,
                        xid: int | None = None) -> None:
        self.execute(
            "UPDATE leases SET state=?, expires_at=COALESCE(?, expires_at), "
            "xid=COALESCE(?, xid), updated_at=? WHERE ip=?",
            (state, expires_at, xid, time.time(), ip),
        )

    def confirm_offer(self, ip: str, expires_at: float, xid: int) -> bool:
        """Convert a live OFFER row into a confirmed lease and drop the
        one-shot offer token/deadline so a replayed old REQUEST can never
        match the new offer afterwards. Returns False if the offer row was
        already released (e.g. swept at its deadline)."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE leases SET state='leased', expires_at=?, xid=?, "
                "offer_token=NULL, offer_deadline=NULL, updated_at=? "
                "WHERE ip=? AND state='offered'",
                (expires_at, xid, time.time(), ip))
            self._conn.commit()
            return cur.rowcount > 0

    def delete_lease(self, ip: str) -> None:
        self.execute("DELETE FROM leases WHERE ip=?", (ip,))

    def prune_offers(self, ttl: float, now: float | None = None) -> None:
        now = now or time.time()
        self.execute(
            "DELETE FROM leases WHERE state='offered' AND offered_at < ?",
            (now - ttl,),
        )

    def expire_offers(self, ttl: float, now: float | None = None) -> list[dict[str, Any]]:
        """Release every unconfirmed OFFER whose confirmation window has
        passed. Rows created by the current code carry an absolute
        offer_deadline (the original deadline survives restarts); legacy
        rows fall back to offered_at + ttl. Returns released rows."""
        now = now or time.time()
        with self._lock:
            rows = self._conn.execute(
                "SELECT ip, mac, offered_at, offer_deadline "
                "FROM leases WHERE state='offered'"
            ).fetchall()
            expired: list[dict[str, Any]] = []
            for r in rows:
                deadline = r["offer_deadline"]
                if deadline is None:
                    deadline = (r["offered_at"] or now) + ttl
                if deadline < now:
                    expired.append({"ip": r["ip"], "mac": r["mac"]})
            for item in expired:
                self._conn.execute(
                    "DELETE FROM leases WHERE ip=? AND state='offered'",
                    (item["ip"],))
            self._conn.commit()
            return expired

    # ---- handover job ---------------------------------------------------
    def save_job(self, cidr: str, status: str, fail_after: int | None,
                 confirmed_count: int, last_error: str | None) -> None:
        now = time.time()
        self.execute(
            "INSERT INTO handover_jobs(id, cidr, status, fail_after, "
            "confirmed_count, last_error, created_at, updated_at) "
            "VALUES (1,?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET cidr=excluded.cidr, "
            "status=excluded.status, fail_after=excluded.fail_after, "
            "confirmed_count=excluded.confirmed_count, "
            "last_error=excluded.last_error, updated_at=excluded.updated_at",
            (cidr, status, fail_after, confirmed_count, last_error, now, now),
        )

    def get_job(self) -> sqlite3.Row | None:
        return self.query_one("SELECT * FROM handover_jobs WHERE id=1")

    def upsert_entry(self, job_id: int, ip: str, state: str,
                     detail: str | None = None) -> None:
        self.execute(
            "INSERT INTO handover_entries(job_id, ip, state, detail, updated_at) "
            "VALUES (1,?,?,?,?) ON CONFLICT(job_id, ip) DO UPDATE SET "
            "state=excluded.state, detail=excluded.detail, updated_at=excluded.updated_at",
            (ip, state, detail, time.time()),
        )

    def list_entries(self) -> list[sqlite3.Row]:
        return self.query(
            "SELECT * FROM handover_entries WHERE job_id=1 ORDER BY ip"
        )

    def get_entry(self, ip: str) -> sqlite3.Row | None:
        return self.query_one(
            "SELECT * FROM handover_entries WHERE job_id=1 AND ip=?", (ip,)
        )

    def reset_entry(self, ip: str, state: str, detail: str | None) -> None:
        self.upsert_entry(1, ip, state, detail)
