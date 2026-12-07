"""FastAPI migration console: orchestrates old/new DHCP servers and serves
the operator web page. It talks to the two server control APIs with httpx
and drives the real UDP DHCP client in a worker thread.
"""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import protocol as proto
from ..dhcp_client import random_mac
from ..lab_session import StepLab

OLD_URL = os.getenv("OLD_API_URL", "http://127.0.0.1:8001")
NEW_URL = os.getenv("NEW_API_URL", "http://127.0.0.1:8002")
HTTP_TIMEOUT = float(os.getenv("CONSOLE_HTTP_TIMEOUT", "5"))

# Where DISCOVER/REQUEST broadcasts/unicasts are sent. Comma separated
# host:port pairs. Docker default is the L2 broadcast on port 67; the local
# loopback lab points at both servers' high UDP ports.
DISCOVER_TARGETS = [
    tuple(t.rsplit(":", 1)) for t in os.getenv(
        "DHCP_DISCOVER_TARGETS", "255.255.255.255:67").split(",") if t
]
DISCOVER_TARGETS = [(h, int(p)) for h, p in DISCOVER_TARGETS]
OLD_UDP = tuple(os.getenv("OLD_UDP_ADDR", "127.0.0.1:67").rsplit(":", 1))
OLD_UDP = (OLD_UDP[0], int(OLD_UDP[1]))
CLIENT_PORT = int(os.getenv("DHCP_CLIENT_PORT", "68"))

# One persistent real-UDP client for the stepwise panel AND the one-shot DORA
# buttons, so two sockets never bind the same client port (which would split
# incoming datagrams under SO_REUSEADDR).
lab = StepLab(client_port=CLIENT_PORT)

app = FastAPI(title="DHCPv4 migration console")
_stop_flag = threading.Event()


def client() -> httpx.Client:
    return httpx.Client(timeout=HTTP_TIMEOUT)


class HandoverStart(BaseModel):
    cidr: str
    fail_after: int | None = Field(default=None, ge=1)


class StepBody(BaseModel):
    ip: str


# ---- aggregated views ----------------------------------------------------
@app.get("/api/overview")
def overview():
    with client() as c:
        old = c.get(f"{OLD_URL}/status").json()
        new = c.get(f"{NEW_URL}/status").json()
        old_leases = c.get(f"{OLD_URL}/leases").json()
        new_leases = c.get(f"{NEW_URL}/leases").json()
        job = c.get(f"{OLD_URL}/handover").json()
    now = time.time()
    table: dict[str, dict] = {}

    def absorb(side: str, ranges: list[dict], leases: list[dict],
               server_id: str) -> None:
        range_map = {r["cidr"]: r for r in ranges}
        for cidr, r in range_map.items():
            first, last = proto.cidr_hosts(cidr)
            for value in range(first, last + 1):
                ip = proto.int_to_ip(value)
                row = table.setdefault(ip, {
                    "ip": ip, "range": cidr, "old": None, "new": None,
                    "owners": {}})
                row["range"] = cidr
                row["owners"][side] = {"owner": r["owner"],
                                       "paused": bool(r["paused"]),
                                       "server_id": server_id}
        for lease in leases:
            row = table.setdefault(lease["ip"], {
                "ip": lease["ip"], "range": None,
                "old": None, "new": None, "owners": {}})
            row[side] = {
                "mac": lease["mac"],
                "state": lease["state"],
                "active": lease.get("active", False),
                "expires_at": lease["expires_at"],
                "imported": bool(lease["imported"]),
                "remaining": (max(0, int(lease["expires_at"] - now))
                              if lease["expires_at"] else None),
            }

    absorb("old", old["ranges"], old_leases, old["server_id"])
    absorb("new", new["ranges"], new_leases, new["server_id"])

    def serving_party(row: dict) -> str:
        owners = row.get("owners", {})
        if owners.get("new", {}).get("owner") == "new":
            return "new"
        if owners.get("old", {}).get("owner") == "old":
            return "old"
        if owners.get("old", {}).get("owner") == "pending":
            return "pending(old paused)"
        return "—"

    rows = []
    for row in sorted(table.values(), key=lambda r: tuple(
            int(x) for x in r["ip"].split("."))):
        row["serving_party"] = serving_party(row)
        row["occupied"] = bool(row["old"] or row["new"])
        rows.append(row)
    return {"old": old, "new": new, "job": job,
            "addresses": rows, "now": now,
            "discover_targets": DISCOVER_TARGETS}


@app.get("/api/events")
def events(limit: int = 80):
    with client() as c:
        return {
            "old": c.get(f"{OLD_URL}/events", params={"limit": limit}).json(),
            "new": c.get(f"{NEW_URL}/events", params={"limit": limit}).json(),
        }


# ---- range controls ------------------------------------------------------
class PauseBody(BaseModel):
    cidr: str
    paused: bool


@app.post("/api/ranges/pause")
def pause_range(body: PauseBody):
    with client() as c:
        r = c.post(f"{OLD_URL}/ranges/pause", params={"cidr": body.cidr},
                   json={"paused": body.paused})
    if r.status_code != 200:
        raise HTTPException(r.status_code, r.text)
    return r.json()


# ---- reservation (old server's retained segment) proxies ----------------
class ResCountBody(BaseModel):
    cidr: str
    reserved_count: int = Field(ge=0)


class ResMacBody(BaseModel):
    cidr: str
    mac: str
    label: str | None = None


def _old_request(method: str, path: str, **kw) -> JSONResponse:
    """Forward a control call to the old instance, preserving its status
    code and JSON body (the 409 'slot shortage' prompt is shown verbatim)."""
    with client() as c:
        r = c.request(method, f"{OLD_URL}{path}", timeout=HTTP_TIMEOUT, **kw)
    try:
        content = r.json()
    except ValueError:
        content = {"detail": r.text}
    return JSONResponse(status_code=r.status_code, content=content)


@app.get("/api/reservation/status")
def reservation_status(cidr: str):
    return _old_request("GET", "/reservation/status", params={"cidr": cidr})


@app.post("/api/reservation/count")
def reservation_count(body: ResCountBody):
    return _old_request("POST", "/reservation/count", json=body.model_dump())


@app.post("/api/reservation/mac/add")
def reservation_mac_add(body: ResMacBody):
    return _old_request("POST", "/reservation/mac/add", json=body.model_dump())


@app.post("/api/reservation/mac/remove")
def reservation_mac_remove(body: ResMacBody):
    return _old_request("POST", "/reservation/mac/remove", json=body.model_dump())


# ---- real UDP DHCP tests -------------------------------------------------
@app.post("/api/client/dora")
def client_dora(requested_ip: str | None = None, mac: str | None = None):
    mac = mac or random_mac()
    return lab.dora_once(mac, DISCOVER_TARGETS, requested_ip=requested_ip)


class LateBody(BaseModel):
    ip: str
    mac: str | None = None
    server_id: str | None = None


@app.post("/api/client/late-request")
def client_late(body: LateBody):
    with client() as c:
        old_status = c.get(f"{OLD_URL}/status").json()
    sid = body.server_id or old_status["server_id"]
    mac = body.mac or random_mac()
    return lab.late_once(mac, OLD_UDP, body.ip, sid)


# ---- stepwise UDP trial (web panel section ⑤) ----------------------------
class StepDiscoverBody(BaseModel):
    mac: str | None = None
    requested_ip: str | None = None
    timeout: float = Field(default=2.0, ge=0.5, le=10)


class StepRequestBody(BaseModel):
    round_id: str | None = None
    token_hex: str | None = None


class StaleDemoBody(BaseModel):
    mac: str | None = None
    requested_ip: str | None = None
    timeout: float = Field(default=2.0, ge=0.5, le=10)


@app.post("/api/lab/discover")
def lab_discover(body: StepDiscoverBody):
    return lab.discover(body.mac, OLD_UDP,
                        requested_ip=body.requested_ip or None,
                        timeout=body.timeout)


@app.post("/api/lab/request")
def lab_request(body: StepRequestBody):
    return lab.request(round_id=body.round_id, token_hex=body.token_hex)


@app.post("/api/lab/stale-demo")
def lab_stale_demo(body: StaleDemoBody):
    return lab.stale_demo(mac=body.mac, target=OLD_UDP, timeout=body.timeout,
                          requested_ip=body.requested_ip or None)


@app.post("/api/lab/reset")
def lab_reset():
    return lab.reset()


# ---- handover orchestration ---------------------------------------------
def _old_post(c: httpx.Client, path: str, **kw) -> dict:
    r = c.post(f"{OLD_URL}{path}", **kw)
    if r.status_code >= 400:
        raise HTTPException(r.status_code, r.text)
    return r.json()


@app.post("/api/handover/start")
def handover_start(body: HandoverStart):
    _stop_flag.clear()
    with client() as c:
        result = _old_post(c, "/handover/start",
                           json={"cidr": body.cidr,
                                 "fail_after": body.fail_after})
        state = c.get(f"{OLD_URL}/handover").json()
    return {"ok": True, "start": result, "state": state}


def _process_one(c: httpx.Client, entry: dict) -> dict:
    ip = entry["ip"]
    if entry["state"] == "free":
        return {"ip": ip, "state": "free", "detail": "no active lease"}
    marked = _old_post(c, "/handover/entry/mark", json={"ip": ip})
    if marked.get("state") == "free":
        return {"ip": ip, "state": "free"}
    # Import on the new side BEFORE confirming: original expiry is carried over.
    r = c.post(f"{NEW_URL}/leases/import", json={
        "ip": ip, "mac": marked["mac"],
        "expires_at": marked["expires_at"],
    })
    if r.status_code >= 400:
        _old_post(c, "/handover/entry/fail",
                  json={"ip": ip, "detail": f"new-side import: {r.text}"})
        return {"ip": ip, "state": "failed", "detail": r.text}
    confirmed = _old_post(c, "/handover/entry/confirm",
                          json={"ip": ip, "detail": "imported & confirmed"})
    return {"ip": ip, "state": "confirmed",
            "confirmed_count": confirmed["confirmed_count"]}


@app.post("/api/handover/step")
def handover_step():
    """Process exactly one pending/failed entry (manual stepping)."""
    with client() as c:
        state = c.get(f"{OLD_URL}/handover").json()
        job = state["job"]
        if not job or job["status"] == "done":
            raise HTTPException(409, "no active handover job")
        entry = next((e for e in state["entries"]
                      if e["state"] in ("pending", "failed")), None)
        if not entry:
            return {"ok": True, "done": True}
        result = _process_one(c, entry)
        state = c.get(f"{OLD_URL}/handover").json()
    return {"ok": True, "processed": result, "state": state}


def _run_auto() -> None:
    try:
        with client() as c:
            while not _stop_flag.is_set():
                state = c.get(f"{OLD_URL}/handover").json()
                job = state["job"]
                if not job or job["status"] in ("done", "interrupted"):
                    return
                entry = next((e for e in state["entries"]
                              if e["state"] in ("pending", "failed")), None)
                if not entry:
                    c.post(f"{OLD_URL}/handover/finalize",
                           json={"cidr": job["cidr"]})
                    c.post(f"{NEW_URL}/ranges",
                           json={"cidr": job["cidr"], "owner": "new"})
                    return
                _process_one(c, entry)
                job = c.get(f"{OLD_URL}/handover").json()["job"]
                if job["status"] == "interrupted":
                    return
                # fail_after simulation is enforced server-side via /fail;
                # the console triggers it when the threshold is reached.
                if job["fail_after"] and job["confirmed_count"] >= job["fail_after"]:
                    next_entry = next((e for e in c.get(
                        f"{OLD_URL}/handover").json()["entries"]
                        if e["state"] in ("pending", "failed")), None)
                    if next_entry:
                        c.post(f"{OLD_URL}/handover/entry/fail", json={
                            "ip": next_entry["ip"],
                            "detail": f"simulated outage after {job['fail_after']} confirmed"
                        })
                        return
    except Exception as exc:  # surfaced in the job state / events
        try:
            with client() as c:
                job = c.get(f"{OLD_URL}/handover").json()["job"]
                if job and job["status"] == "running":
                    c.post(f"{OLD_URL}/handover/abort",
                           json={"ip": "console",
                                 "detail": f"console error: {exc}"})
        except Exception:
            pass


@app.post("/api/handover/auto")
def handover_auto():
    _stop_flag.clear()
    threading.Thread(target=_run_auto, name="handover-auto", daemon=True).start()
    return {"ok": True, "mode": "auto"}


@app.post("/api/handover/stop")
def handover_stop():
    _stop_flag.set()
    with client() as c:
        state = c.get(f"{OLD_URL}/handover").json()
        entry = next((e for e in state["entries"]
                      if e["state"] in ("pending", "marked")), None)
        if entry:
            _old_post(c, "/handover/entry/fail",
                      json={"ip": entry["ip"], "detail": "operator interrupted"})
        elif state["job"] and state["job"]["status"] == "running":
            c.post(f"{OLD_URL}/handover/abort",
                   json={"ip": "console", "detail": "operator interrupted"})
        state = c.get(f"{OLD_URL}/handover").json()
    return {"ok": True, "state": state}


@app.post("/api/handover/retry")
def handover_retry():
    """Resume an interrupted job. Confirmed entries stay confirmed; the
    import API is idempotent so retried entries never double-create leases."""
    with client() as c:
        r = c.post(f"{OLD_URL}/handover/retry")
        if r.status_code >= 400:
            raise HTTPException(r.status_code, r.text)
    return handover_auto()


@app.post("/api/handover/finalize")
def handover_finalize():
    with client() as c:
        state = c.get(f"{OLD_URL}/handover").json()
        job = state["job"]
        if not job:
            raise HTTPException(409, "no job")
        r = c.post(f"{OLD_URL}/handover/finalize", json={"cidr": job["cidr"]})
        if r.status_code >= 400:
            raise HTTPException(r.status_code, r.text)
        c.post(f"{NEW_URL}/ranges", json={"cidr": job["cidr"], "owner": "new"})
        state = c.get(f"{OLD_URL}/handover").json()
    return {"ok": True, "state": state}


# ---- web page ------------------------------------------------------------
static_dir = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=static_dir), name="static")


@app.get("/")
def index():
    return FileResponse(static_dir / "index.html")
