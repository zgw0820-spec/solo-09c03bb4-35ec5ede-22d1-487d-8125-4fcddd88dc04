"""End-to-end self test for the DHCPv4 migration lab.

Spawns old/new DHCP servers and the console as real subprocesses (fresh
SQLite files, high UDP ports) and exercises the whole requirement list over
real UDP sockets and the real HTTP APIs. Run with the project venv:

    python -I tests/run_e2e.py
"""
from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import protocol as proto  # noqa: E402
from app.dhcp_client import DHCPClient, random_mac  # noqa: E402
from app.reservation import normalize_mac  # noqa: E402

OLD_API = "http://127.0.0.1:8001"
NEW_API = "http://127.0.0.1:8002"
CONSOLE = "http://127.0.0.1:8080"
OLD_UDP = ("127.0.0.10", 1067)
NEW_UDP = ("127.0.0.11", 1068)
TARGETS = [OLD_UDP, NEW_UDP]
CLIENT_PORT = 1069
HANDOVER = "10.10.20.16/28"
OUTSIDE = "10.10.20.32/28"

PASS, FAIL = "PASS", "FAIL"
results: list[tuple[str, bool, str]] = []


def check(name: str, condition: bool, detail: str = "") -> bool:
    results.append((name, condition, detail))
    print(f"  [{PASS if condition else FAIL}] {name}" + (f" — {detail}" if detail else ""))
    return condition


def wait_http(url: str, timeout: float = 15) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            httpx.get(url, timeout=1).raise_for_status()
            return
        except Exception:
            time.sleep(0.3)
    raise RuntimeError(f"service never came up: {url}")


def assert_ports_free() -> None:
    """Fail fast with a clear message instead of silently sharing a UDP port
    (SO_REUSEADDR would let two servers bind and the kernel would split
    datagrams between them)."""
    busy = []
    for port in (1067, 1068, 1069):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            busy.append(f"UDP/{port}")
        finally:
            s.close()
    for port in (8001, 8002, 8080):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            busy.append(f"TCP/{port}")
        finally:
            s.close()
    if busy:
        raise RuntimeError(
            f"ports already in use: {busy}. Stop leftover lab processes first.")


def spawn(env: dict, *argv: str, name: str) -> subprocess.Popen:
    base = dict(os.environ, PYTHONUNBUFFERED="1")
    base.update(env)
    log = tempfile.NamedTemporaryFile(delete=False, prefix=f"{name}-",
                                      suffix=".log", dir="/tmp")
    proc = subprocess.Popen([sys.executable, "-E", *argv],
                            env=base, stdout=log, stderr=subprocess.STDOUT,
                            cwd=str(ROOT))
    proc.log_path = log.name  # type: ignore[attr-defined]
    return proc


def main() -> int:
    assert_ports_free()
    lab = tempfile.mkdtemp(prefix="dhcp-e2e-")
    old_db, new_db = f"{lab}/old.db", f"{lab}/new.db"
    role_env = lambda role, port, db: {
        "DHCP_ROLE": role, "DHCP_SERVER_PORT": str(port),
        "DHCP_UNICAST_REPLY": "1", "DHCP_DB_PATH": db,
        "DHCP_SERVER_ID": f"127.0.0.{10 if role == 'old' else 11}",
        # Short offer window so the expiry/release scenario is fast; the
        # absolute offer_deadline still survives process restarts.
        "DHCP_OFFER_TTL": "20",
    }
    procs = []
    try:
        # seed first
        seed_env = dict(os.environ, **role_env("old", 1067, old_db))
        subprocess.run([sys.executable, "-E", "-m", "app.seed"],
                       env=seed_env, check=True, cwd=str(ROOT))

        procs.append(spawn({**role_env("old", 1067, old_db), "API_PORT": "8001"},
                           "-m", "app.server_app", name="old"))
        procs.append(spawn({**role_env("new", 1068, new_db), "API_PORT": "8002"},
                           "-m", "app.server_app", name="new"))
        procs.append(spawn({
            "OLD_API_URL": OLD_API, "NEW_API_URL": NEW_API,
            "OLD_UDP_ADDR": "127.0.0.10:1067",
            "DHCP_CLIENT_PORT": str(CLIENT_PORT),
            "DHCP_DISCOVER_TARGETS": "127.0.0.10:1067,127.0.0.11:1068",
        }, "-m", "uvicorn", "app.console.app:app",
            "--host", "127.0.0.1", "--port", "8080", name="console"))

        wait_http(f"{OLD_API}/status")
        wait_http(f"{NEW_API}/status")
        wait_http(f"{CONSOLE}/api/overview")
        print("services up; lab dir:", lab)

        # 1. protocol round-trip
        pkt = proto.DHCPPacket(
            op=proto.BOOTREQUEST, xid=0xDEADBEEF,
            chaddr=bytes.fromhex("0200000000aa"),
            options={proto.OPT_MSG_TYPE: bytes([proto.DISCOVER]),
                     proto.OPT_REQUESTED_IP: proto._ip_bytes("10.10.20.17")})
        again = proto.parse_packet(pkt.encode())
        check("DHCP 报文编码/解码往返",
              again.xid == 0xDEADBEEF and again.msg_type == proto.DISCOVER
              and again.requested_ip == "10.10.20.17"
              and again.chaddr.hex() == "0200000000aa")

        # 2. first-time DORA over real UDP, served by old (new owns nothing)
        with DHCPClient(client_port=CLIENT_PORT) as cli:
            mac1 = random_mac()
            r1 = cli.dora(mac1, TARGETS)
        check("首次取址 DORA 成功且由旧机发租",
              r1["ok"]
              and r1["selected_offer"]["server_id"] == "127.0.0.10"
              and r1["acks"][0]["server_id"] == "127.0.0.10",
              f"offers={[o['server_id'] for o in r1.get('offers', [])]} "
              f"acks={[a['server_id'] for a in r1.get('acks', [])]}")
        first_ip = r1["selected_offer"]["yiaddr"]
        old_leases = {l["ip"]: l for l in httpx.get(f"{OLD_API}/leases").json()}
        check("旧机持久化新租约",
              first_ip in old_leases
              and old_leases[first_ip]["mac"] == mac1
              and old_leases[first_ip]["state"] == "leased",
              f"ip={first_ip} rows={sorted(old_leases)}")

        # 3. same MAC reboots -> keeps the same address
        with DHCPClient(client_port=CLIENT_PORT) as cli:
            r2 = cli.dora(mac1, TARGETS)
        check("同 MAC 再次取址沿用原地址",
              r2["ok"] and r2["selected_offer"]["yiaddr"] == first_ip)

        # 4. pause a range: its own addresses must never be offered (the
        #    server may still offer an address from another active range).
        httpx.post(f"{CONSOLE}/api/ranges/pause",
                   json={"cidr": OUTSIDE, "paused": True}).raise_for_status()
        with DHCPClient(client_port=CLIENT_PORT) as cli:
            r_paused = cli.dora(random_mac(), TARGETS,
                                requested_ip="10.10.20.35")
        paused_leak = [o for o in r_paused.get("offers", [])
                       if proto.in_cidr(o["yiaddr"], OUTSIDE)]
        check("暂缓段内不发新租约（无该段 OFFER）",
              not paused_leak,
              f"leaked offers={paused_leak}")
        # only one ACK per REQUEST (no duplicated delivery on loopback)
        single_ack = len(r_paused.get("acks", [])) <= 1 and not (
            r_paused.get("acks") and r_paused.get("naks"))
        check("单次 REQUEST 不会同时收到 ACK 与 NAK",
              single_ack,
              f"acks={len(r_paused.get('acks', []))} naks={len(r_paused.get('naks', []))}")
        httpx.post(f"{CONSOLE}/api/ranges/pause",
                   json={"cidr": OUTSIDE, "paused": False}).raise_for_status()
        with DHCPClient(client_port=CLIENT_PORT) as cli:
            r_out = cli.dora(random_mac(), TARGETS, requested_ip="10.10.20.36")
        check("段外地址旧机照常发租",
              r_out["ok"]
              and r_out["selected_offer"]["server_id"] == "127.0.0.10"
              and proto.in_cidr(r_out["selected_offer"]["yiaddr"], OUTSIDE),
              r_out.get("selected_offer"))

        # 5. late REQUEST against the old server before handover for an IP it
        #    no longer has an offer for -> NAK, never ACK
        with DHCPClient(client_port=CLIENT_PORT) as cli:
            late0 = cli.late_request(random_mac(), OLD_UDP,
                                     "10.10.20.23", "127.0.0.10")
        check("无对应 Offer 的迟到 REQUEST 不回 ACK",
              late0["ok"] and not any(x["type"] == "ACK" for x in late0["replies"]),
              late0["verdict"])

        # 6. start handover with a fault injection after 2 confirmations
        httpx.post(f"{CONSOLE}/api/handover/start",
                   json={"cidr": HANDOVER, "fail_after": 2}).raise_for_status()
        check("交接启动后旧机把段标记为 pending 并暂缓发租",
              any(r["cidr"] == HANDOVER and r["owner"] == "pending" and r["paused"]
                  for r in httpx.get(f"{OLD_API}/ranges").json()))
        httpx.post(f"{CONSOLE}/api/handover/auto").raise_for_status()
        deadline = time.time() + 15
        while time.time() < deadline:
            job = httpx.get(f"{OLD_API}/handover").json()["job"]
            if job["status"] == "interrupted":
                break
            time.sleep(0.3)
        job = httpx.get(f"{OLD_API}/handover").json()["job"]
        check("故障注入触发后任务处于 interrupted，已确认租约保留",
              job["status"] == "interrupted" and job["confirmed_count"] == 2,
              f"status={job['status']} confirmed={job['confirmed_count']}")
        # explicit abort is idempotent while interrupted and keeps progress
        ab = httpx.post(f"{OLD_API}/handover/abort",
                        json={"ip": "console", "detail": "test abort"})
        check("显式中止接口可用且不丢已确认进度",
              ab.status_code == 200
              and httpx.get(f"{OLD_API}/handover").json()["job"]["confirmed_count"] == 2)

        # 7. both sides retain the confirmed leases
        state = httpx.get(f"{OLD_API}/handover").json()
        confirmed = [e["ip"] for e in state["entries"] if e["state"] == "confirmed"]
        new_leases = {l["ip"]: l for l in httpx.get(f"{NEW_API}/leases").json()}
        old_now = {l["ip"]: l for l in httpx.get(f"{OLD_API}/leases").json()}
        check("新机保留已确认迁入租约（带 imported 标记）",
              all(ip in new_leases and new_leases[ip]["imported"] for ip in confirmed),
              str(confirmed))
        check("旧机同样保留已确认租约记录",
              all(ip in old_now for ip in confirmed))

        # 8. imported lease keeps the ORIGINAL expiry
        ip0 = confirmed[0]
        orig = old_now[ip0]["expires_at"]
        check("迁入租约沿用原到期时间（未被延长）",
              abs(new_leases[ip0]["expires_at"] - orig) < 1.0,
              f"old={orig:.1f} new={new_leases[ip0]['expires_at']:.1f}")

        # 9. retry: resumes and finishes; import is idempotent
        httpx.post(f"{CONSOLE}/api/handover/retry").raise_for_status()
        deadline = time.time() + 20
        while time.time() < deadline:
            job = httpx.get(f"{OLD_API}/handover").json()["job"]
            if job["status"] == "done":
                break
            time.sleep(0.3)
        job = httpx.get(f"{OLD_API}/handover").json()["job"]
        new_ranges = {r["cidr"]: r for r in httpx.get(f"{NEW_API}/ranges").json()}
        check("中断重试后任务完成且地址段转交新机",
              job["status"] == "done"
              and new_ranges.get(HANDOVER, {}).get("owner") == "new",
              f"job={job['status']}")
        dup = httpx.post(f"{CONSOLE}/api/handover/finalize")
        check("重复完成交接被明确拒绝(409)", dup.status_code == 409,
              f"http={dup.status_code}")

        # 10. after handover the NEW server answers DORA for the range
        new_used = {l["ip"] for l in httpx.get(f"{NEW_API}/leases").json()}
        first_h, last_h = proto.cidr_hosts(HANDOVER)
        free_h = next(proto.int_to_ip(v) for v in range(first_h, last_h + 1)
                      if proto.int_to_ip(v) not in new_used)
        with DHCPClient(client_port=CLIENT_PORT) as cli:
            r_new = cli.dora(random_mac(), TARGETS, requested_ip=free_h)
        check("交接后由新机为该段发租",
              r_new["ok"] and r_new["selected_offer"]["server_id"] == "127.0.0.11"
              and proto.in_cidr(r_new["selected_offer"]["yiaddr"], HANDOVER),
              str(r_new.get("selected_offer")))

        # 11. old server must NAK a late REQUEST for an old offer post-handover
        target_ip = confirmed[0]
        with DHCPClient(client_port=CLIENT_PORT) as cli:
            late1 = cli.late_request(random_mac(), OLD_UDP,
                                     target_ip, "127.0.0.10")
        check("交接后旧机对迟到 REQUEST 回 NAK 而非 ACK",
              late1["ok"] and any(x["type"] == "NAK" for x in late1["replies"])
              and not any(x["type"] == "ACK" for x in late1["replies"]),
              late1["verdict"] + " " + str(late1["replies"]))

        # 12. old server also NAKs a renewal for a handed-over address
        with DHCPClient(client_port=CLIENT_PORT) as cli:
            xid = int.from_bytes(os.urandom(4), "big")
            req = cli._build(proto.REQUEST, random_mac(), xid,
                             ciaddr=target_ip)  # renewal style, no SID
            cli._send(req, OLD_UDP)
            replies = cli._recv_replies(time.time() + 2)
        check("旧机对已转交地址的续约 REQUEST 同样拒绝",
              all(r.msg_type != proto.ACK for r, _ in replies),
              str([proto.MSG_NAMES.get(r.msg_type) for r, _ in replies]))

        # 13. outside range remains fully on the old server
        old_used2 = {l["ip"] for l in httpx.get(f"{OLD_API}/leases").json()}
        first_o, last_o = proto.cidr_hosts(OUTSIDE)
        free_o = next(proto.int_to_ip(v) for v in range(first_o, last_o + 1)
                      if proto.int_to_ip(v) not in old_used2)
        with DHCPClient(client_port=CLIENT_PORT) as cli:
            r_still = cli.dora(random_mac(), TARGETS, requested_ip=free_o)
        check("段外地址始终由旧机服务",
              r_still["ok"]
              and r_still["selected_offer"]["server_id"] == "127.0.0.10"
              and proto.in_cidr(r_still["selected_offer"]["yiaddr"], OUTSIDE),
              str(r_still.get("selected_offer")))

        # 14. console aggregated overview renders every address with party
        ov = httpx.get(f"{CONSOLE}/api/overview").json()
        party = {r["ip"]: r["serving_party"] for r in ov["addresses"]}
        check("网页逐址视图正确标注发租方",
              party.get(target_ip) == "new"
              and party.get("10.10.20.33") == "old",
              f"{target_ip}={party.get(target_ip)} 10.10.20.33={party.get('10.10.20.33')}")

        # 15. restart old server: leases and done-job survive (durable SQLite)
        old_proc = next(p for p in procs if p.log_path.startswith("/tmp/old-"))
        old_proc.send_signal(signal.SIGTERM)
        old_proc.wait(timeout=8)
        restarted = spawn({**role_env("old", 1067, old_db), "API_PORT": "8001"},
                          "-m", "app.server_app", name="old-restart")
        procs.append(restarted)
        wait_http(f"{OLD_API}/status")
        job2 = httpx.get(f"{OLD_API}/handover").json()["job"]
        leases2 = httpx.get(f"{OLD_API}/leases").json()
        check("旧机重启后租约与交接状态持久保留",
              job2["status"] == "done" and len(leases2) >= len(old_now),
              f"job={job2['status']} leases={len(leases2)}")

        # 16. idempotent re-import never creates duplicates / extends expiry
        before = len(httpx.get(f"{NEW_API}/leases").json())
        resp = httpx.post(f"{NEW_API}/leases/import", json={
            "ip": ip0, "mac": new_leases[ip0]["mac"],
            "expires_at": new_leases[ip0]["expires_at"] + 9999}).json()
        after = httpx.get(f"{NEW_API}/leases").json()
        check("重复导入幂等且不延长到期时间",
              resp.get("idempotent") and len(after) == before
              and {l["ip"]: l for l in after}[ip0]["expires_at"]
              == new_leases[ip0]["expires_at"])

        # ===== 17. 抢修终端保留段（旧机留守段 OUTSIDE = 10.10.20.32/28）====
        RES = OUTSIDE

        def res_status(cidr: str = RES) -> dict:
            return httpx.get(f"{CONSOLE}/api/reservation/status",
                             params={"cidr": cidr}, timeout=10).json()

        def res_count(n: int, cidr: str = RES) -> httpx.Response:
            return httpx.post(f"{CONSOLE}/api/reservation/count",
                             json={"cidr": cidr, "reserved_count": n}, timeout=10)

        def lab_post(path: str, body: dict, timeout: float = 30) -> dict:
            return httpx.post(f"{CONSOLE}/api/lab/{path}", json=body,
                              timeout=timeout).json()

        check("MAC 归一化兼容大写与连字符",
              normalize_mac("02-AA-BB-CC-DD-EE") == "02:aa:bb:cc:dd:ee")

        st = res_status()
        seed_macs = {m["mac"] for m in st.get("reserved_macs", [])}
        check("种子为留守段配置保留数 4 并登记两台抢修 MAC",
              st.get("exists") and st["reserved_count"] == 4
              and {"02:00:00:00:00:91", "02:00:00:00:00:92"} <= seed_macs
              and st["hosts_total"] == 14,
              f"r={st['reserved_count']} macs={sorted(seed_macs)} "
              f"free={st['free_count']} occupied={st['occupied_count']}")

        # 18. raising the count beyond current free slots -> 409 prompt and
        #     the previous setting is left untouched.
        f_now = st["free_count"]
        r_over = res_count(f_now + 1)
        over_body = r_over.json()
        detail = over_body.get("detail")
        msg_over = detail.get("message", "") if isinstance(detail, dict) else str(detail)
        check("调高保留数时空位不足 -> 409 提示并沿用原设置",
              r_over.status_code == 409 and "空位不足" in msg_over
              and res_status()["reserved_count"] == 4,
              f"http={r_over.status_code} msg={msg_over[:140]}")
        r_neg = httpx.post(f"{OLD_API}/reservation/count",
                           json={"cidr": RES, "reserved_count": -1})
        check("负数保留数被拒绝(422)", r_neg.status_code == 422,
              f"http={r_neg.status_code}")
        r_404 = httpx.get(f"{CONSOLE}/api/reservation/status",
                          params={"cidr": "10.9.9.0/28"})
        check("未知段查询返回 404", r_404.status_code == 404,
              f"http={r_404.status_code}")

        # MAC registry proxy add/remove on the seeded retained segment.
        r_add = httpx.post(f"{CONSOLE}/api/reservation/mac/add",
                           json={"cidr": RES, "mac": "02:00:00:00:00:77",
                                 "label": "e2e临时"})
        check("网页代理登记抢修 MAC 成功",
              r_add.status_code == 200
              and "02:00:00:00:00:77"
              in {m["mac"] for m in r_add.json()["reserved_macs"]},
              f"http={r_add.status_code}")
        r_del = httpx.post(f"{CONSOLE}/api/reservation/mac/remove",
                           json={"cidr": RES, "mac": "02:00:00:00:00:77"})
        check("网页代理移除抢修 MAC 成功",
              r_del.status_code == 200
              and "02:00:00:00:00:77"
              not in {m["mac"] for m in res_status()["reserved_macs"]})
        r_badmac = httpx.post(f"{OLD_API}/reservation/mac/add",
                              json={"cidr": RES, "mac": "not-a-mac"})
        check("非法 MAC 被拒绝(400)", r_badmac.status_code == 400,
              f"http={r_badmac.status_code}")

        # ===== 19. deterministic floor/registry/stale/expiry/restart on a
        #           fresh dedicated segment so earlier DORA leftovers cannot
        #           perturb the exact slot arithmetic ======================
        RES2 = "10.10.20.96/28"   # .97-.110
        cr = httpx.post(f"{OLD_API}/ranges", json={"cidr": RES2, "owner": "old"})
        check("为保留策略自测新建独立 /28 留守段",
              cr.status_code == 200, f"http={cr.status_code} {cr.text[:120]}")
        # Pause the demo segment so RES2 is the only active old-owned pool
        # while the gate is exercised (the paused segment's config is still
        # readable and its pause flag must survive the later restart).
        hp = httpx.post(f"{CONSOLE}/api/ranges/pause",
                        json={"cidr": RES, "paused": True})
        check("自测期间暂停演示段，避免多段分配干扰计数",
              hp.status_code == 200, f"http={hp.status_code}")

        s2 = res_status(RES2)
        check("新段初始 14 主机、0 占用、保留数 0",
              s2["hosts_total"] == 14 and s2["occupied_count"] == 0
              and s2["free_count"] == 14 and s2["reserved_count"] == 0,
              str({k: s2[k] for k in
                   ("hosts_total", "occupied_count", "free_count", "reserved_count")}))

        R2 = 13  # free-1: one ordinary OFFER leaves exactly R2 slots
        check("新段保留数设为 13（= 当前空位-1）",
              res_count(R2, RES2).status_code == 200)

        m_ord1 = random_mac()
        d1 = lab_post("discover", {"mac": m_ord1,
                                   "requested_ip": "10.10.20.97", "timeout": 2.0})
        check("边界内普通终端获得 OFFER(.97)，offer 后空位恰为保留数",
              d1.get("ok") and d1["offers"][0]["yiaddr"] == "10.10.20.97"
              and bool(d1["offers"][0].get("offer_token")),
              str(d1.get("offers"))[:160])
        q1 = lab_post("request", {"round_id": d1["round_id"]})
        check("边界 OFFER 凭令牌 REQUEST 获 ACK",
              q1.get("ok") and (q1.get("ack") or {}).get("yiaddr") == "10.10.20.97",
              q1.get("verdict"))
        leases2 = {l["ip"]: l for l in httpx.get(f"{OLD_API}/leases").json()}
        check("边界租约落库 .97 且归属 m_ord1",
              leases2["10.10.20.97"]["state"] == "leased"
              and leases2["10.10.20.97"]["mac"] == m_ord1)

        # Occupied=1, free=13=R2. Another ordinary offer would leave 12<13.
        m_ord2 = random_mac()
        sb = res_status(RES2)
        d2 = lab_post("discover", {"mac": m_ord2,
                                   "requested_ip": "10.10.20.98", "timeout": 1.5})
        sa = res_status(RES2)
        check("达到保留下限后普通终端被拦截（无 OFFER、不占位）",
              not d2.get("ok") and d2.get("offers") == []
              and sa["occupied_count"] == sb["occupied_count"] == 1
              and sa["free_count"] == sb["free_count"] == 13,
              f"err={str(d2.get('error'))[:100]} "
              f"occ={sb['occupied_count']}->{sa['occupied_count']}")
        ev = httpx.get(f"{CONSOLE}/api/events", params={"limit": 200},
                       timeout=10).json()["old"]
        check("拦截写入 RESERVE-BLOCK 事件（含 MAC 与 reserved=13）",
              any(e["kind"] == "RESERVE-BLOCK" and m_ord2 in e["detail"]
                  and "reserved=13" in e["detail"] for e in ev),
              str([e["detail"] for e in ev if e["kind"] == "RESERVE-BLOCK"][-2:]))

        # A registered repair MAC may consume a reserved slot at the floor.
        m_rep = random_mac()
        httpx.post(f"{CONSOLE}/api/reservation/mac/add",
                   json={"cidr": RES2, "mac": m_rep, "label": "e2e抢修机"}
                   ).raise_for_status()
        d3 = lab_post("discover", {"mac": m_rep,
                                   "requested_ip": "10.10.20.99", "timeout": 2.0})
        check("已登记抢修 MAC 在保留下限处仍获 OFFER(.99)",
              d3.get("ok") and d3["offers"][0]["yiaddr"] == "10.10.20.99",
              str(d3.get("error"))[:140])
        q3 = lab_post("request", {"round_id": d3["round_id"]})
        check("抢修 MAC 的 REQUEST 获 ACK", q3.get("ok"), q3.get("verdict"))
        rep_slot = next(s for s in res_status(RES2)["slots"]
                        if s["ip"] == "10.10.20.99")
        check("空位视图把 .99 标为 leased 且带抢修标记",
              rep_slot["status"] == "leased" and rep_slot["repair_mac"] is True,
              str(rep_slot))
        httpx.post(f"{CONSOLE}/api/reservation/mac/remove",
                   json={"cidr": RES2, "mac": m_rep}).raise_for_status()

        # Same address (.100) offered twice to the same MAC with fresh tokens;
        # the old-token REQUEST must NAK, the new-token one must ACK.
        res_count(2, RES2).raise_for_status()
        sd = lab_post("stale-demo",
                      {"mac": random_mac(), "requested_ip": "10.10.20.100",
                       "timeout": 2.0}, timeout=30)
        check("同址(.100)同 MAC 两次 OFFER 地址相同且令牌不同",
              sd.get("same_ip") is True and sd.get("ip") == "10.10.20.100"
              and sd.get("token_changed") is True,
              f"same={sd.get('same_ip')} changed={sd.get('token_changed')}")
        stale = sd.get("stale_request", {})
        check("旧 DHCPREQUEST（旧令牌）被 NAK，不能确认新 Offer",
              stale.get("verdict", "").startswith("NAK")
              and stale.get("acked") is False
              and not any(r["type"] == "ACK" for r in stale.get("replies", [])),
              stale.get("verdict"))
        fresh = sd.get("fresh_request", {})
        check("新 DHCPREQUEST（新令牌）获 ACK",
              fresh.get("acked") is True
              and str(fresh.get("verdict", "")).startswith("ACK"),
              fresh.get("verdict"))
        sd_leases = {l["ip"]: l for l in httpx.get(f"{OLD_API}/leases").json()}
        check(".100 最终成为演练 MAC 的有效租约",
              sd_leases.get("10.10.20.100", {}).get("state") == "leased"
              and sd_leases["10.10.20.100"]["mac"] == sd["mac"])

        # Unconfirmed OFFER (.101) expires and releases the address. The test
        # process sets DHCP_OFFER_TTL=20 for every spawned server.
        exp_mac = random_mac()
        de = lab_post("discover", {"mac": exp_mac,
                                   "requested_ip": "10.10.20.101", "timeout": 2.0})
        check("到期释放场景：先取得未确认 OFFER(.101)",
              de.get("ok") and de["offers"][0]["yiaddr"] == "10.10.20.101",
              str(de.get("error"))[:140])
        exp_ip = "10.10.20.101"
        released = False
        dl = time.time() + 32
        while time.time() < dl:
            if exp_ip not in {l["ip"] for l in
                              httpx.get(f"{OLD_API}/leases").json()}:
                released = True
                break
            time.sleep(0.5)
        check("未确认 Offer 到期即释放 .101（记录删除、空位恢复）", released)
        ev2 = httpx.get(f"{CONSOLE}/api/events", params={"limit": 250},
                        timeout=10).json()["old"]
        check("事件日志记录 OFFER-EXPIRE .101",
              any(e["kind"] == "OFFER-EXPIRE" and exp_ip in e["detail"] for e in ev2))
        check("释放后 .101 空位视图回到 free",
              next(s for s in res_status(RES2)["slots"] if s["ip"] == exp_ip)["status"] == "free")

        # Operator settings survive another old-server restart; an OFFER issued
        # just before the restart is still confirmed within its original
        # deadline with the persisted token.
        persist_mac = "02:AA:BB:CC:DD:EE"
        httpx.post(f"{CONSOLE}/api/reservation/mac/add",
                   json={"cidr": RES2, "mac": persist_mac, "label": "重启留存"}) \
            .raise_for_status()
        pc = res_count(3, RES2)
        check("重启前把 RES2 保留数设为 3", pc.status_code == 200,
              f"http={pc.status_code} {pc.text[:120]}")
        probe2_mac = random_mac()
        dp = lab_post("discover", {"mac": probe2_mac,
                                   "requested_ip": "10.10.20.102", "timeout": 2.0})
        check("重启持久化测试：重启前发出 OFFER(.102)",
              dp.get("ok") and dp["offers"][0]["yiaddr"] == "10.10.20.102",
              str(dp.get("error"))[:140])
        probe2_round = dp["round_id"]

        old_restart = next(p for p in procs
                           if getattr(p, "log_path", "").startswith("/tmp/old-restart-"))
        old_restart.send_signal(signal.SIGTERM)
        old_restart.wait(timeout=8)
        procs.append(spawn({**role_env("old", 1067, old_db), "API_PORT": "8001"},
                           "-m", "app.server_app", name="old-restart2"))
        wait_http(f"{OLD_API}/status")
        sp = res_status(RES2)
        pmacs = {m["mac"] for m in sp["reserved_macs"]}
        check("旧机重启后 RES2 保留数=3 与登记 MAC 沿用原设置",
              sp["reserved_count"] == 3 and "02:aa:bb:cc:dd:ee" in pmacs,
              f"r={sp['reserved_count']} macs={sorted(pmacs)}")
        check("重启后演示段 OUTSIDE 的暂停状态同样沿用",
              res_status(RES)["paused"] is True)
        qp = lab_post("request", {"round_id": probe2_round}, timeout=12)
        check("重启后原 OFFER(.102) 按原时限/原令牌仍可确认（ACK）",
              qp.get("ok") and (qp.get("ack") or {}).get("yiaddr") == "10.10.20.102",
              f"verdict={qp.get('verdict')} "
              f"replies={[r['type'] for r in qp.get('replies', [])]}")
        lr = {l["ip"]: l for l in httpx.get(f"{OLD_API}/leases").json()}
        check("重启后确认的 .102 租约落库且 MAC 正确",
              lr.get("10.10.20.102", {}).get("state") == "leased"
              and lr["10.10.20.102"]["mac"] == probe2_mac, "10.10.20.102")

    finally:
        for p in procs:
            try:
                p.send_signal(signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.time() + 5
        for p in procs:
            remaining = max(0.1, deadline - time.time())
            try:
                p.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                p.kill()
        time.sleep(0.3)  # let the UDP sockets fully release

    failed = [n for n, ok, _ in results if not ok]
    print("\n================ 自测汇总 ================")
    for n, ok, detail in results:
        print(f"[{PASS if ok else FAIL}] {n}" + (f" ({detail})" if not ok and detail else ""))
    print(f"共 {len(results)} 项，通过 {len(results) - len(failed)}，失败 {len(failed)}")
    if failed:
        print("\n服务日志：")
        for p in procs:
            lp = getattr(p, "log_path", None)
            if lp and Path(lp).exists():
                print(f"--- {lp} ---")
                print(Path(lp).read_text()[-2000:])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
