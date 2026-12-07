# DHCPv4 在线迁移实验室

把一段装机地址从旧 DHCPv4 服务器在线转交给新服务器的完整实现：旧/新实例各自
持久化租约，控制台网页驱动逐址交接，并在**本地真实 UDP 套接字**上跑通首次取址
（DORA）、迟到请求与中断重试。

## 架构

```
                    ┌──────────────────────────┐
  浏览器  ─────────▶│  FastAPI 迁移控制台 :8080  │  聚合视图 / 交接编排 / 真实 UDP 测试客户端
                    └──────┬──────────────┬──────┘
                     HTTP  │              │ HTTP
              ┌───────────▼──┐      ┌────▼───────────┐
              │ 旧 DHCP 实例  │      │ 新 DHCP 实例    │
              │ FastAPI:8001 │      │ FastAPI:8002   │
              │ UDP :67      │      │ UDP :67        │
              │ SQLite 租约  │      │ SQLite 租约    │
              └──────┬───────┘      └───────┬────────┘
                     └──────── 真实 UDP ─────┘
                          DISCOVER/OFFER/REQUEST/ACK/NAK
```

同一份服务器代码（`app/`）以 `DHCP_ROLE=old|new` 跑两份；行为完全由 SQLite 中
的地址段归属（`old / new / pending`）与暂缓标志驱动，没有角色专属分支。

| 模块 | 职责 |
| --- | --- |
| `app/protocol.py` | 纯标准库实现的 DHCPv4（RFC 2131/2132）报文编解码与 CIDR 工具 |
| `app/storage.py` | SQLite 持久层：租约、地址段、交接任务/条目、审计事件 |
| `app/dhcp_server.py` | UDP 引擎与 DISCOVER/OFFER/REQUEST/ACK/NAK 等消息处理 |
| `app/server_app.py` | 单实例 FastAPI 控制面（状态查询、租约导入、交接条目状态机） |
| `app/dhcp_client.py` | 真实 UDP 测试客户端：DORA、迟到 REQUEST、DECLINE |
| `app/console/app.py` | 控制台后端：聚合两边状态、编排交接、驱动 UDP 测试 |
| `app/console/static/index.html` | 单页控制台（原生 HTML/JS，无外部依赖） |
| `app/seed.py` | 演示初始数据（两个 /28 段与若干有效租约） |

## 关键语义如何落地

- **段内暂缓发租、段外照常**：交接启动即把该段置为 `pending + paused`，DISCOVER
  不会拿到该段地址（显式请求该段 IP 同样拦截）；其它段不受影响。
- **新机只给已接手的地址发租**：新机仅对 owner=new 的段分配地址；对段外
  REQUEST 回 NAK。
- **有效租约沿用原到期时间**：交接时旧机把 `(ip, mac, expires_at)` 经
  `/leases/import` 写入新机（`imported=1`），ACK 时不延长到期；导入接口幂等，
  重复导入不新建、不延期。
- **地址仍归原终端**：交接条目以 MAC 锁定，旧机保留租约记录直到整段 finalize；
  finalize 仅切换段归属，旧机因不再拥有该段而无法再产生任何 ACK。
- **迟到 REQUEST 绝不 ACK**：旧机对非自有段的任何 REQUEST（含旧 Offer 对应的
  迟到选择请求、续约请求）一律 NAK；无对应 Offer 的选择请求同样 NAK。
- **中断可重试、已确认租约保留**：故障注入把任务置 `interrupted`，`/handover/retry`
  只把 failed/marked 条目重新排队，confirmed 条目与两边租约原样保留。
- **逐址可见**：控制台 `/api/overview` 汇总每个地址的发租方、占用、新旧记录与
  交接条目状态，3 秒自动刷新。

## 用 Docker Compose 启动

```bash
docker compose up --build
# 控制台:        http://localhost:8080
# 旧机控制 API:  http://localhost:8001
# 新机控制 API:  http://localhost:8002
```

三容器接入同一 bridge 网络 `10.10.20.0/24`（旧机 .10 / 新机 .11 / 控制台 .20），
DHCP 走容器间 L2 广播（255.255.255.255:67），租约库写入命名卷 `old_data/new_data`，
容器重启后租约与交接状态不丢。

## 无 Docker 时的本地联调（高端口 UDP 回环）

```bash
pip install -r requirements.txt   # 或使用现有虚拟环境
./scripts/run_local_lab.sh        # http://127.0.0.1:8080
```

旧机 UDP 1067 / 新机 UDP 1068 / 测试客户端 1069，全部为真实 UDP 单播套接字，
报文按 DHCP 选项 54（server-id）区分实例。

## 自测

```bash
python -I tests/run_e2e.py
```

脚本自建临时 SQLite 库并拉起三个真实进程，覆盖 21 项断言（报文往返、首次 DORA、
同 MAC 续址、暂缓段、段外服务、迟到 REQUEST 不 ACK、故障注入、原到期时间保留、
幂等导入、中断重试、finalize 后新旧权责、进程重启持久化等）。启动前会预检
1067/1068/1069/8001/8002/8080 端口，防止残留进程因 `SO_REUSEADDR` 分流数据报。

## 网页操作

1. **① 地址段交接**：填 CIDR（默认 `10.10.20.16/28`），可选“确认 N 址后中断”
   故障注入；支持自动交接、手动单步、模拟中断、中断重试、完成交接。
2. **段内暂缓**：对旧机自有段单独切换暂缓（默认演示段 `10.10.20.32/28`）。
3. **② 本地 UDP 实测**：真实 DISCOVER→OFFER→REQUEST→ACK，可选 MAC/请求 IP。
4. **③ 迟到请求试跑**：向旧机重放旧 Offer 对应的 REQUEST，页面给出
   `NAK (correct) / ACK (VIOLATION) / silent` 判定。
5. 下方逐址表格显示发租方、占用、新旧租约（含剩余时间/迁入标记）与交接条目；
   底部是双方实时事件日志。

## 范围与余项

- 实现的是 DHCPv4 核心消息与迁移所需选项（1/3/6/28/50/51/53/54/55/58/59/61），
  不含 BOOTP 中继（giaddr 转发）、DHCPv6、租约文件与 ISC Kea 格式互导。
- Docker 网络依赖 bridge 上的容器间广播；宿主机防火墙若拦截 UDP 67/68 需放行。
- 演示数据写在 `app/seed.py`，地址池按 /28 小网段设计以便网页完整展示；
  换大网段只需调整 CIDR（逐址表按段内全部主机地址生成）。
