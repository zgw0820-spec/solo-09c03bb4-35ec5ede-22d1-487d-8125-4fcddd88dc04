# DHCPv4 在线迁移实验室

把一段装机地址从旧 DHCPv4 服务器在线转交给新服务器的完整实现：旧/新实例各自
持久化租约，控制台网页驱动逐址交接，并在**本地真实 UDP 套接字**上跑通首次取址
（DORA）、迟到请求与中断重试。

在此基础上实现了**集中装机的抢修终端保留位**：在网页给旧机的**留守段**设置保留数、
登记可用保留空位的抢修终端 MAC；普通终端首次取址必须在“发出 Offer 后仍留够保留空位”
时才能从该段领地址，有效租约与未超时 Offer 都占位；保留数可在取址期间调高，空位不足
时保存被拒并沿用原设置；重启后设置与未确认 Offer 的原时限都保留；未确认 Offer 到期
自动释放；每个 Offer 带私有令牌，旧 REQUEST 无法确认同一地址同一 MAC 的新 Offer。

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
| `app/protocol.py` | 纯标准库实现的 DHCPv4（RFC 2131/2132）报文编解码与 CIDR 工具；含私有选项 224（Offer 令牌） |
| `app/storage.py` | SQLite 持久层：租约（含 Offer 令牌/绝对截止时间）、地址段（含保留数）、抢修 MAC 登记、交接任务/条目、审计事件；启动自动补列迁移；Offer 到期清扫 |
| `app/reservation.py` | 保留策略纯逻辑：MAC 归一化、段内占用核算（有效租约＋未超时 Offer）、“Offer 后空位 ≥ 保留数”判定、保存前空位校验、逐址空位视图 |
| `app/dhcp_server.py` | UDP 引擎与 DISCOVER/OFFER/REQUEST/ACK/NAK 等消息处理；保留下限闸门、抢修 MAC 豁免、同 MAC 待确认 Offer 同址再发、令牌/时限校验、1s 到期释放线程 |
| `app/server_app.py` | 单实例 FastAPI 控制面（状态查询、租约导入、交接状态机、`/reservation/*` 保留设置与 MAC 登记） |
| `app/dhcp_client.py` | 真实 UDP 测试客户端：DORA（回带 Offer 令牌）、迟到 REQUEST、DECLINE，以及逐包解码 `describe_packet` |
| `app/lab_session.py` | 网页分步试取址的有状态 UDP 会话：分步 DISCOVER/REQUEST、同址二次 Offer＋旧 REQUEST 重放演练、回包解码 |
| `app/console/app.py` | 控制台后端：聚合两边状态、编排交接、代理保留设置、驱动共享 UDP 会话做分步实测 |
| `app/console/static/index.html` | 单页控制台（原生 HTML/JS，无外部依赖）：交接、保留段设置/登记/空位、分步报文转录、逐址表、事件日志 |
| `app/seed.py` | 演示初始数据（两个 /28 段、若干有效租约；留守段 `10.10.20.32/28` 默认保留 4 位并登记两台抢修 MAC；重跑不覆盖设置） |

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

## 抢修终端保留段（本次新增）

集中装机时，旧机保留的 `10.10.20.32/28`（`.33–.46`，共 14 个主机位）作为
**留守段**，在网页「④ 抢修终端保留段」中配置：

- **保留数 `R`**：始终为抢修终端留出的空位数，持久化在 SQLite `ranges.reserved_count`。
  种子默认 `R=4`，并登记 `02:00:00:00:00:91/92` 两台抢修 MAC（带备注）。
- **抢修 MAC 登记**：`reserved_macs(cidr, mac, label)` 表；MAC 输入兼容大小写与
  `-`/`:` 分隔，统一归一化为小写冒号形式，非法格式返回 400。登记的 MAC 取址时
  不受普通终端下限限制，可直接使用保留空位；逐址格子带「抢修」角标。
- **普通终端发租闸门**：对未登记 MAC 的首次分配，服务器先按当前**有效租约＋未超时
  Offer** 核算占用，再模拟把候选地址的新 Offer 计入占用，要求
  `段主机数 − 占用(含新Offer) ≥ R`。不满足时该段不发 Offer，写 `RESERVE-BLOCK`
  事件（含 `free_after_offer` 与 `reserved`），并继续尝试其它活跃段。
- **保存校验与沿用原设置**：`POST /reservation/count` 用当前实时空位校验
  `R ≤ 当前空位`（空位＝主机数 − 有效租约 − 未超时 Offer）。调高到空位不足时返回
  `409 {detail:{message,current_free,reserved_count,...}}`，**不写库**，网页红色提示
  并把输入框恢复为原保留数；取址进行中也可随时保存，新值对之后的 DISCOVER 立即生效。
- **占位口径与到期释放**：`leased` 且未过 `expires_at`、`offered` 且未过
  `offer_deadline` 都占位。每个 Offer 在生成时写入绝对截止时间
  `offer_deadline = now + DHCP_OFFER_TTL`（默认 30s，自测环境设 20s），后台 1s
  清扫线程删除到期 Offer 行（即释放地址）并写 `OFFER-EXPIRE` 事件；REQUEST 到达时
  也会二次校验时限。重启后设置与登记从 SQLite 恢复，已发 Offer 仍按**原绝对时限**
  确认，不重置 TTL。
- **旧 REQUEST 不能确认新 Offer**：每个 Offer 生成 16 字节随机令牌，通过私有选项
  **224**（`OPT_OFFER_TOKEN`，RFC 2132 保留给私有用途的 224–254）下发；分步客户端
  在 REQUEST 中原样回带。同一 MAC 对其未超时 Offer 再次 DISCOVER 时，服务器按
  MAC 亲和**重发同一地址但换发新令牌/新截止时间**；REQUEST 令牌与当前行不符即回
  NAK（`STALE-REQUEST` 事件）。网页「引导演练」一键跑两轮 DISCOVER＋旧/新两个
  REQUEST，页面逐包展示解码后的选项、令牌与原始 HEX。
- **分步 UDP 试取址**：控制台持有一个常驻 `StepLab` 客户端套接字（Compose 内
  UDP/68 且带 `NET_BIND_SERVICE`，本地联调 UDP/1069），提供
  `POST /api/lab/discover`、`/api/lab/request`、`/api/lab/stale-demo`、
  `/api/lab/reset`；所有回包经 `describe_packet` 解码（类型/xid/yiaddr/server-id/
  全部选项/224 令牌/原始报文 hex）。原有的一键 DORA 与迟到请求也复用同一套接字，
  避免两个套接字同绑客户端端口导致数据报被 SO_REUSEADDR 分流。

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
pip install -r requirements.txt
python -I tests/run_e2e.py
```

脚本自建临时 SQLite 库并拉起三个真实进程（旧/新服务器＋控制台，高端口 UDP 回环），
**共 57 项断言全部通过**。原有迁移链路覆盖：报文往返、首次 DORA、同 MAC 续址、
暂缓段、段外服务、迟到 REQUEST 不 ACK、故障注入、原到期时间保留、幂等导入、
中断重试、finalize 后新旧权责、进程重启持久化等。

新增保留段覆盖（第 17–24 组）：

- 种子默认 `R=4`＋两台抢修 MAC；保留数超当前空位返回 409 且沿用原值；负数 422、
  未知段 404、非法 MAC 400；控制台代理登记/移除 MAC。
- 独立 /28 段上的精确边界：`R=13=空位-1` 时普通终端 `.97` 的 Offer 后恰留 13 位并
  ACK；占用 1 后再取 `.98` 被 `RESERVE-BLOCK` 拦截、无 Offer、不占位、审计事件含
  `free_after_offer=12 reserved=13`；登记抢修 MAC 在同一下限处仍取 `.99` 并带
  抢修标记。
- 同址 `.100` 同 MAC 两次 Offer 令牌不同；旧令牌 REQUEST 得 NAK、新令牌 REQUEST 得
  ACK，地址最终为该 MAC 租约。
- `DHCP_OFFER_TTL=20` 下未确认 Offer `.101` 到期被清扫删除、空位恢复、
  `OFFER-EXPIRE` 入日志。
- 旧机再次重启后 `R=3` 与 MAC 登记、演示段暂停状态均沿用；重启前发出的 `.102` Offer
  在原时限内凭原令牌确认 ACK，租约落库。

启动前会预检 1067/1068/1069/8001/8002/8080 端口，防止残留进程因
`SO_REUSEADDR` 分流数据报。另用 `scripts/run_local_lab.sh` 起三进程做过一次
浏览器同路径人工冒烟（页面标记、409 提示、保存/登记、分步 DORA、引导演练、
下限拦截与抢修豁免、到期释放事件均符合预期）。

## 网页操作

1. **① 地址段交接**：填 CIDR（默认 `10.10.20.16/28`），可选“确认 N 址后中断”
   故障注入；支持自动交接、手动单步、模拟中断、中断重试、完成交接。
2. **段内暂缓**：对旧机自有段单独切换暂缓（默认演示段 `10.10.20.32/28`）。
3. **② 本地 UDP 实测**：真实 DISCOVER→OFFER→REQUEST→ACK，可选 MAC/请求 IP；
   客户端自动回带 Offer 令牌。
4. **③ 迟到请求试跑**：向旧机重放旧 Offer 对应的 REQUEST，页面给出
   `NAK (correct) / ACK (VIOLATION) / silent` 判定。
5. **④ 抢修终端保留段**：选择留守段（默认 `10.10.20.32/28`），填写保留数保存
   （空位不足时红色提示并自动恢复原值）；登记/移除抢修 MAC；下方格子实时显示每个
   地址是空闲/有效租约/未超时 Offer、MAC、剩余秒数与“抢修”角标，顶部给出主机数、
   租约/Offer 占用与空位数。
6. **⑤ 分步 UDP 试取址**：填 MAC（可随机）与可选请求 IP，先「步骤 1 发 DISCOVER」
   查看每个 OFFER 回包的完整解码（含 option 224 令牌与原始 HEX），再「步骤 2 发
   REQUEST」查看 ACK/NAK；或点「引导演练：同址二次 Offer → 重放旧 REQUEST」，
   自动验证旧令牌 REQUEST 被 NAK、新令牌 REQUEST 获 ACK。
7. 下方逐址表格显示发租方、占用、新旧租约（含剩余时间/迁入标记）与交接条目；
   底部是双方实时事件日志（含 `RESERVE-SET/RESERVE-MAC/RESERVE-BLOCK/
   OFFER-EXPIRE/STALE-REQUEST`）。

## 范围与余项

- 实现的是 DHCPv4 核心消息与迁移所需选项（1/3/6/28/50/51/53/54/55/58/59/61），
  另用**私有选项 224** 承载 Offer 令牌以区分同址同 MAC 的新旧 Offer；不含 BOOTP
  中继（giaddr 转发）、DHCPv6、租约文件与 ISC Kea 格式互导。
- 选项 224 是本实验的仪表化扩展：网页分步客户端与 `DHCPClient.dora` 会回带令牌，
  服务器对“带令牌但不匹配”的 REQUEST 一律 NAK；不带该选项的标准 DHCP 客户端按
  常规 Offer/MAC/时限校验处理（实验室未接真实 commodity DHCP 客户端）。
- 保留数是“段内空闲计数”口径：只约束普通终端的新 Offer；已登记抢修 MAC 豁免；
  服务器在某段被保留下限拦截后仍可按既有多段逻辑从其它活跃段发 Offer（网页报文
  卡片的 yiaddr 可看出答段）。生产部署通常只保留一个留守段、交接段处于
  pending/paused，即题目描述的拓扑。
- Docker 网络依赖 bridge 上的容器间广播；宿主机防火墙若拦截 UDP 67/68 需放行。
  本交付环境没有 Docker/Compose 守护进程（`docker` 不存在、无 sudo），因此 Compose
  未在该沙箱内实际 `up`；已做 YAML/环境变量静态校验，且全部应用代码路径由
  `tests/run_e2e.py` 以等价的三进程真实 UDP/HTTP 拓扑（高端口回环、`-E` 子进程）
  跑通，并另用 `scripts/run_local_lab.sh` 做了浏览器同路径冒烟。有 Docker 的环境
  执行 `docker compose up --build` 即可按 README 开头验证。
- 演示数据写在 `app/seed.py`，地址池按 /28 小网段设计以便网页完整展示；
  换大网段只需调整 CIDR（逐址表/空位格按段内全部主机地址生成，大网段建议只看
  汇总或分页）。
- 网页未做浏览器自动化截图（沙箱无 Chromium）；前端 JS 已通过 `node --check`，
  其调用的全部接口均由 e2e 与手工冒烟实测。
