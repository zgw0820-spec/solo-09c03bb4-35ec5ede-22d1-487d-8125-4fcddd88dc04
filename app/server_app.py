"""FastAPI control plane for a DHCPv4 migration-side instance.

The same application is started twice with DHCP_ROLE=old|new. It exposes the
lease/range state, the per-address handover step protocol and an audit log;
the UDP engine in dhcp_server.DHCPServer serves real DHCP traffic.
"""
from __future__ import annotations

import contextlib
import time

import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from . import protocol as proto
from .config import Config
from .dhcp_server import DHCPServer, LEASED, OWNER_NEW, OWNER_OLD, OWNER_PENDING
from .reservation import (
    normalize_mac,
    segment_status,
    validate_reserved_count,
    ReservationError,
)
from .storage import Store


class RangeIn(BaseModel):
    cidr: str
    owner: str | None = None
    paused: bool = False


class PauseIn(BaseModel):
    paused: bool


class ReservedCountIn(BaseModel):
    cidr: str
    reserved_count: int = Field(ge=0)


class ReservedMacIn(BaseModel):
    cidr: str
    mac: str
    label: str | None = None


class LeaseIn(BaseModel):
    ip: str
    mac: str
    expires_at: float
    state: str = LEASED


class JobIn(BaseModel):
    cidr: str
    fail_after: int | None = Field(default=None, ge=1)


class EntryIn(BaseModel):
    ip: str
    detail: str | None = None


class ImportIn(BaseModel):
    ip: str
    mac: str
    expires_at: float


class FinalizeIn(BaseModel):
    cidr: str


def create_app(cfg: Config | None = None) -> FastAPI:
    cfg = cfg or Config()
    store = Store(cfg.db_path)
    engine = DHCPServer(cfg, store)

    @contextlib.asynccontextmanager
    async def lifespan(_app: FastAPI):
        store.prune_offers(cfg.offer_ttl)
        engine.start()
        try:
            yield
        finally:
            engine.stop()
            store.close()

    app = FastAPI(title=f"DHCPv4 migration - {cfg.role} server", lifespan=lifespan)
    app.state.cfg = cfg
    app.state.store = store
    app.state.engine = engine

    # ---- status / introspection ----------------------------------------
    @app.get("/status")
    def status():
        return {
            "role": cfg.role,
            "server_id": cfg.server_id,
            "dhcp_port": cfg.dhcp_port,
            "now": time.time(),
            "ranges": [dict(r) for r in store.list_ranges()],
            "lease_count": len(store.list_leases()),
        }

    @app.get("/leases")
    def leases():
        now = time.time()
        out = []
        for r in store.list_leases():
            d = dict(r)
            d["active"] = (
                d["state"] == LEASED
                and (d["expires_at"] is None or d["expires_at"] > now)
            )
            out.append(d)
        return out

    @app.get("/ranges")
    def ranges():
        return [dict(r) for r in store.list_ranges()]

    @app.post("/ranges")
    def add_range(body: RangeIn):
        owner = body.owner or cfg.role
        if owner not in (OWNER_OLD, OWNER_NEW, OWNER_PENDING):
            raise HTTPException(400, "owner must be old|new|pending")
        store.upsert_range(body.cidr, owner, body.paused)
        store.add_event("api", "RANGE", f"{body.cidr} owner={owner} paused={body.paused}")
        return {"ok": True}

    @app.post("/ranges/pause")
    def pause_range(body: PauseIn, cidr: str):
        row = store.get_range(cidr)
        if not row:
            raise HTTPException(404, "unknown range")
        if row["owner"] != cfg.role:
            raise HTTPException(409, f"range owned by {row['owner']}, not {cfg.role}")
        store.set_range_paused(cidr, body.paused)
        store.add_event("api", "PAUSE", f"{cidr} paused={body.paused}")
        return {"ok": True, "cidr": cidr, "paused": body.paused}

    # ---- repair-terminal reservation (old server's retained segment) ------
    @app.get("/reservation/status")
    def reservation_status(cidr: str):
        if not store.get_range(cidr):
            raise HTTPException(404, f"unknown range {cidr}")
        return segment_status(store, cidr, offer_ttl=cfg.offer_ttl)

    @app.post("/reservation/count")
    def reservation_count(body: ReservedCountIn):
        row = store.get_range(body.cidr)
        if not row:
            raise HTTPException(404, f"unknown range {body.cidr}")
        if row["owner"] != cfg.role:
            raise HTTPException(
                409, f"range owned by {row['owner']}, not {cfg.role}")
        try:
            # Validates against CURRENT free slots (live leases + live offers).
            validate_reserved_count(
                store, body.cidr, body.reserved_count, cfg.offer_ttl)
        except ReservationError as exc:
            # Save rejected: the persisted setting is untouched ("沿用原设置").
            raise HTTPException(409, detail={
                "message": str(exc),
                "cidr": body.cidr,
                "requested": body.reserved_count,
                "current_free": segment_status(
                    store, body.cidr, offer_ttl=cfg.offer_ttl)["free_count"],
                "reserved_count": int(row["reserved_count"]),
            })
        store.set_reserved_count(body.cidr, body.reserved_count)
        st = segment_status(store, body.cidr, offer_ttl=cfg.offer_ttl)
        store.add_event(
            "api", "RESERVE-SET",
            f"{body.cidr} reserved_count={body.reserved_count} "
            f"free={st['free_count']} occupied={st['occupied_count']}")
        return {"ok": True, **st}

    @app.post("/reservation/mac/add")
    def reservation_mac_add(body: ReservedMacIn):
        row = store.get_range(body.cidr)
        if not row:
            raise HTTPException(404, f"unknown range {body.cidr}")
        if row["owner"] != cfg.role:
            raise HTTPException(
                409, f"range owned by {row['owner']}, not {cfg.role}")
        try:
            mac = normalize_mac(body.mac)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        store.add_reserved_mac(body.cidr, mac, body.label)
        store.add_event("api", "RESERVE-MAC",
                        f"{body.cidr} register repair terminal mac={mac} "
                        f"label={body.label or '-'}")
        return {"ok": True, **segment_status(
            store, body.cidr, offer_ttl=cfg.offer_ttl)}

    @app.post("/reservation/mac/remove")
    def reservation_mac_remove(body: ReservedMacIn):
        row = store.get_range(body.cidr)
        if not row:
            raise HTTPException(404, f"unknown range {body.cidr}")
        try:
            mac = normalize_mac(body.mac)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
        removed = store.remove_reserved_mac(body.cidr, mac)
        store.add_event("api", "RESERVE-MAC",
                        f"{body.cidr} unregister repair terminal mac={mac} "
                        f"removed={removed}")
        return {"ok": True, "removed": removed,
                **segment_status(store, body.cidr, offer_ttl=cfg.offer_ttl)}

    @app.post("/leases/import")
    def import_lease(body: ImportIn):
        """Idempotent import of a confirmed lease from the other side."""
        existing = store.get_lease_by_ip(body.ip)
        if existing:
            if existing["mac"] == body.mac:
                # Same lease already imported: confirm again, never extend.
                store.add_event("handover", "IMPORT-SKIP",
                                f"{body.ip} already imported (idempotent)")
                return {"ok": True, "ip": body.ip, "idempotent": True}
            raise HTTPException(409, f"{body.ip} occupied by {existing['mac']}")
        store.upsert_lease(body.ip, body.mac, LEASED, offered_at=None,
                           expires_at=body.expires_at, xid=None, imported=True)
        store.add_event("handover", "IMPORT",
                        f"{body.ip} mac={body.mac} expires_at={body.expires_at:.0f}")
        return {"ok": True, "ip": body.ip}

    @app.post("/leases/seed")
    def seed_lease(body: LeaseIn):
        store.upsert_lease(body.ip, body.mac, body.state,
                           offered_at=time.time(),
                           expires_at=body.expires_at, xid=None)
        return {"ok": True}

    @app.get("/events")
    def events(limit: int = 100):
        return store.list_events(limit)

    # ---- handover: single-row state machine (driven by the console) ----
    @app.post("/handover/start")
    def handover_start(body: JobIn):
        row = store.get_range(body.cidr)
        if cfg.role != OWNER_OLD:
            raise HTTPException(409, "only the old server owns handover jobs")
        if not row:
            raise HTTPException(404, "unknown range")
        if row["owner"] == OWNER_NEW:
            raise HTTPException(409, "range already handed over")
        first, last = proto.cidr_hosts(body.cidr)
        store.save_job(body.cidr, "running", body.fail_after, 0, None)
        store.upsert_range(body.cidr, OWNER_PENDING, paused=True)
        # One entry per address in the range.
        for value in range(first, last + 1):
            ip = proto.int_to_ip(value)
            lease = store.get_lease_by_ip(ip)
            state = "pending" if lease and lease["state"] == LEASED else "free"
            store.upsert_entry(1, ip, state,
                               "active lease" if state == "pending" else "no active lease")
        store.add_event("handover", "START",
                        f"{body.cidr} paused, {last - first + 1} addresses queued")
        return {"ok": True, "entries": len(store.list_entries())}

    @app.post("/handover/entry/mark")
    def entry_mark(body: EntryIn):
        job = store.get_job()
        if not job:
            raise HTTPException(409, "no handover job")
        entry = store.get_entry(body.ip)
        if not entry:
            raise HTTPException(404, "unknown entry")
        if entry["state"] not in ("pending", "failed"):
            return {"ok": True, "ip": body.ip, "state": entry["state"], "noop": True}
        lease = store.get_lease_by_ip(body.ip)
        if not lease or lease["state"] != LEASED:
            store.upsert_entry(1, body.ip, "free", "no active lease at mark time")
            return {"ok": True, "ip": body.ip, "state": "free"}
        store.upsert_entry(1, body.ip, "marked",
                           body.detail or f"mac={lease['mac']} locked on old side")
        store.add_event("handover", "MARK", f"{body.ip} mac={lease['mac']}")
        return {"ok": True, "ip": body.ip, "state": "marked",
                "mac": lease["mac"], "expires_at": lease["expires_at"]}

    @app.post("/handover/entry/confirm")
    def entry_confirm(body: EntryIn):
        job = store.get_job()
        if not job:
            raise HTTPException(409, "no handover job")
        entry = store.get_entry(body.ip)
        if not entry:
            raise HTTPException(404, "unknown entry")
        if entry["state"] == "confirmed":
            return {"ok": True, "ip": body.ip, "noop": True}
        if entry["state"] != "marked":
            raise HTTPException(409, f"entry is {entry['state']}, mark first")
        store.upsert_entry(1, body.ip, "confirmed", body.detail or "imported by new side")
        job2 = store.get_job()
        store.save_job(job2["cidr"], job2["status"], job2["fail_after"],
                       job2["confirmed_count"] + 1, job2["last_error"])
        lease = store.get_lease_by_ip(body.ip)
        store.add_event("handover", "CONFIRM",
                        f"{body.ip} retained on old side until range finalization"
                        + (f" mac={lease['mac']}" if lease else ""))
        return {"ok": True, "ip": body.ip, "state": "confirmed",
                "confirmed_count": store.get_job()["confirmed_count"]}

    @app.post("/handover/entry/fail")
    def entry_fail(body: EntryIn):
        entry = store.get_entry(body.ip)
        if not entry:
            raise HTTPException(404, "unknown entry")
        store.upsert_entry(1, body.ip, "failed", body.detail or "simulated interruption")
        job = store.get_job()
        store.save_job(job["cidr"], "interrupted", job["fail_after"],
                       job["confirmed_count"], body.detail or "simulated interruption")
        store.add_event("handover", "FAIL", f"{body.ip} {body.detail}")
        return {"ok": True, "state": "interrupted"}

    @app.post("/handover/abort")
    def handover_abort(body: EntryIn):
        """Mark the running job interrupted (used by fault injection / stop)."""
        job = store.get_job()
        if not job:
            raise HTTPException(409, "no handover job")
        if job["status"] != "done":
            store.save_job(job["cidr"], "interrupted", job["fail_after"],
                           job["confirmed_count"], body.detail or "aborted")
            store.add_event("handover", "ABORT", body.detail or "operator abort")
        return {"ok": True, "state": store.get_job()["status"]}

    @app.post("/handover/retry")
    def handover_retry():
        """Resume an interrupted job. Confirmed entries stay confirmed;
        failed/marked entries return to pending for a safe re-run."""
        job = store.get_job()
        if not job:
            raise HTTPException(409, "no handover job")
        if job["status"] == "done":
            raise HTTPException(409, "job already completed")
        reset = 0
        for entry in store.list_entries():
            if entry["state"] in ("failed", "marked"):
                store.upsert_entry(1, entry["ip"], "pending",
                                   "requeued after interruption")
                reset += 1
        store.save_job(job["cidr"], "running", None,
                       job["confirmed_count"], None)
        store.add_event("handover", "RETRY",
                        f"resumed; {reset} entries requeued, "
                        f"{job['confirmed_count']} confirmed retained")
        return {"ok": True, "requeued": reset,
                "confirmed_count": job["confirmed_count"]}

    @app.post("/handover/finalize")
    def handover_finalize(body: FinalizeIn):
        job = store.get_job()
        if not job:
            raise HTTPException(409, "no handover job")
        if job["status"] == "done":
            raise HTTPException(409, "handover already finalized")
        entries = store.list_entries()
        unfinished = [e["ip"] for e in entries if e["state"] not in
                      ("confirmed", "free")]
        if unfinished:
            raise HTTPException(409, f"unfinished entries: {unfinished[:5]}")
        store.set_range_owner(body.cidr, OWNER_NEW)
        # Old side keeps the confirmed lease rows (history + audit) but they no
        # longer belong to an old-owned range, so no ACK can ever be produced.
        store.save_job(body.cidr, "done", job["fail_after"],
                       job["confirmed_count"], None)
        store.add_event("handover", "DONE",
                        f"{body.cidr} owner -> new; {job['confirmed_count']} leases migrated")
        return {"ok": True, "cidr": body.cidr, "owner": OWNER_NEW}

    @app.get("/handover")
    def handover_state():
        job = store.get_job()
        return {
            "job": dict(job) if job else None,
            "entries": [dict(e) for e in store.list_entries()],
        }

    return app


def main() -> None:
    cfg = Config()
    app = create_app(cfg)
    uvicorn.run(app, host=cfg.api_host, port=cfg.api_port, log_level="warning")


if __name__ == "__main__":
    main()
