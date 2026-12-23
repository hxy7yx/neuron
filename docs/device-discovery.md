# Neuron 设备发现使用与验收

[前端接口与离线校验](discovery-frontend/contract.md) · [采集隔离压测](device-discovery-pressure.md)

适用 Linux，首期支持 Modbus TCP。入口为 Neuron REST，管理员可以监听指定网卡已有的通信，也可以直接或分块导入 pcap 或 pcapng。在线监听期间即可查询设备清单、协议依据、站号、原始值、近期历史、读数候选和诊断，文件导入结束后一次性返回结果。不会新增采集节点、自动发布点表、主动连接 PLC、枚举寄存器或发出读写请求。静默设备无法通过这两种入口发现。

发现模块用抓包文件或在线接口提供的时间记录请求与响应。对照画面时使用匹配响应的观测时间，单位为 Unix 毫秒。离线导入保留原始报文时间。`published_at` 仅表示网关收到该版发现结果的时刻。采集节点的缓存更新时间和 PLC 源时间各有独立含义，不能替代响应的观测时间。

## 1. 构建和部署

需要 Neuron 原有构建环境及 libpcap 开发包。功能默认关闭。只需要原始寄存器回放工具时，可单独开 `ENABLE_DISCOVERY_REPLAY`。

```sh
cmake -S . -B build/discovery -DCMAKE_BUILD_TYPE=Release -DENABLE_DEVICE_DISCOVERY=ON
cmake --build build/discovery -j4
(cd build/discovery && ctest --output-on-failure)
```

- 将同一构建的 `neuron`、`libneuron-base.so` 和 `neuron-discovery-worker` 配套部署。两个可执行文件放在同一受保护目录。运行时主程序通过自身路径定位子进程，主程序无需链接 libpcap。子进程缺失时任务失败，网关可以照常启动。
- 发现接口跟随 Neuron 全局 HTTP 鉴权设置。独立部署默认启用鉴权，需使用本机 admin 重新登录取得发现权限。普通账号和外部签发令牌不能调用。
- NeuronEX 以 `--disable_auth` 启动 Neuron 时，需要上层服务为所有发现接口校验管理员权限。这项集成需单独验收。此模式下 Neuron 自身不再校验令牌，任何能直连后端的人都能发起监听或读取结果。请限制后端管理端口的访问范围，仅通过受控的管理入口对外服务。
- 离线任务无需网卡权限。独立 Neuron 默认只开放离线入口。固定网卡用 `NEURON_DISCOVERY_INTERFACE` 指定已授权接口名，设为空时禁用在线入口。该配置优先于自动模式。回环接口 `lo` 可用于本机的 Modbus TCP 通信。接口必须能收到目标双向流量，普通交换端口开启混杂模式也可能看不到其他端口的单播。
- NeuronEX 设备发现版的 systemd 服务默认设置 `NEURON_DISCOVERY_AUTO=1`。这允许 NeuronEX 管理员从当前可用的以太网接口和本机回环接口中选择一张，不会自行启动观测。自动模式跳过未就绪、常见无线和容器接口。生产环境如按网口限制权限，运维人员可在 `/etc/default/neuronex-discovery` 固定一张授权网卡并重启服务。
- 回环观测无需预设南向节点、端口或点位。工作进程在 `lo` 上关闭混杂模式，仅接收 IPv4 TCP，按已有的请求与响应匹配规则识别服务。帧数会包括本机管理通信。仅有握手的本机服务不会进入设备清单。该模式覆盖非标准端口。没有轮询流量时，系统无法被动识别静默设备。
- 自动模式中的 `modbus_interfaces` 只提示优先顺序。网关从正在运行的 Modbus TCP 客户端配置中最多检查 32 条记录，按 IPv4 地址和端口查询本机路由，不执行 DNS 或向现场发包。返回值仅包含可用网卡名。没有配置、路由不可查或配置库繁忙时，可继续观测 `interfaces` 中的接口。未配置的目标与地址同样参加解析。
- 仅让受控的子进程具备打开该网卡所需的权限。限制子进程文件的执行用户和目录写权限。不要为了发现让 Neuron 主进程以 root 运行。子进程在打开网卡后清空 Linux capabilities。导入文件时先清空再解析。网卡不可用时查任务的 `reason`。
- 分块上传需要可写的本地磁盘目录，默认使用工作目录中的 `persistence/`。可以在启动服务前设置 `NEURON_DISCOVERY_TMPDIR` 指向独立数据盘上已有的受保护目录。文件系统须支持 Linux `O_TMPFILE`，拒绝 tmpfs 和 ramfs。开始和写入每块前都检查可用空间，要求足以容纳剩余字节并留出 16 MiB。空间检查不预留磁盘，仍需应对其他业务同时写入。缺少合适目录不影响直接导入和实时监听。
- 调用方不能指定路径、过滤表达式或覆盖固定网卡。自动模式启动时重新取得接口清单，拒绝已经失效或不在清单内的接口，所选接口随任务传递给独立子进程。管理端仍使用 Neuron 的 HTTP 服务，部署时需限制管理入口访问和并发请求量。任务限额在 HTTP 收到请求体后才生效。

## 2. 接口与示例

Neuron 原生接口统一使用 `POST /api/v2/discovery/` 前缀。仅 `import` 直接传输二进制，其余请求均使用 JSON。下列示例使用开启鉴权的独立测试实例，假定调用方已从本机安全取得环境变量 `TOKEN`。

| 路径 | 输入 | 结果 |
| --- | --- | --- |
| `capabilities` | 空 | 自动模式额外返回 `interfaces` 和 `modbus_interfaces`，仅有一张可用网卡时 `interface` 是其名称，否则为 null。固定模式沿用旧格式。打开权限在启动任务时检查。协议见 `protocols` 和 `protocol` |
| `capture/start` | `{"duration":10}` 或 `{}` | 显式时长 1～604800 秒。空对象采用默认 28800 秒（8 小时）。自动模式客户端应传 `{"duration":10,"interface":"eth0"}`，省略接口仅在恰好一张可用时允许。固定模式不接受客户端指定接口。受理后返回 `{"session":1}` |
| `import` | 直接传入非空 pcap / pcapng 文件字节，最多 1 MiB | 受理后返回会话编号，无需提供文件名 |
| `import/start` | `{"filename":"empty.pcap","total_bytes":24,"network":"lab","request_id":"trial-01"}` | 返回 `session`、`max_chunk_bytes`、`received_bytes` 和 `next_seq` |
| `import/chunk` | `{"session":2,"seq":0,"data":"1MOyoQIABAAAAAAAAAAAAP//AAABAAAA"}` | 返回当前上传进度。示例是只有 24 字节文件头的空 pcap，可验证空清单 |
| `import/finish` | `{"session":2}` | 返回 `{"session":2,"reused":false}`。以返回的编号查询结果 |
| `sessions` | 空 | 最近 4 条任务，含编号、来源、状态、原因、结果版本、发布时间及是否已封存 |
| `capture/stop`、`import/cancel` | `{"session":1}` | 同一种取消操作，按编号作用于指定任务。重复调用返回现有状态 |
| `devices` | `{"session":1}` | 返回该会话最新的运行中快照或封存清单和诊断。未生成结果时返回 409，已淘汰或编号不存在时返回 404 |
| `devices` | `{"session":1,"after_revision":3}` | 仅用于在线会话。按版本返回一版增量、无需更新的状态或可用于重新同步的完整清单 |
| `registers` | `{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"area":"holding"}` | 返回已匹配读响应的地址、最新原始值、统计与来源。支持按版本分页，见第 2.4 节 |
| `snapshot` | `{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"area":"holding","at":1797213794037}` | 给出该时刻及之前的最后观测值。翻页用 `start=next` 和同一 `revision` |
| `changes` | `{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"from":1797213794000,"to":1797213795000}` | 按时间返回读值变化与缺口。翻页用 `cursor=next` 和同一 `revision` |
| `match` | `{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"window_ms":0,"readings":[{"id":"r1","value":"6.38","at":1797213794037}]}` | 根据读数查实际采样，返回地址、类型、字序、倍率、误差和响应编号 |

```sh
base=http://127.0.0.1:7000/api/v2/discovery
discovery_post() {
    endpoint=$1
    shift
    curl -sS -X POST -H "Authorization: Bearer $TOKEN" "$base/$endpoint" "$@"
}
discovery_post capabilities
discovery_post import -H 'Content-Type: application/octet-stream' \
    --data-binary @tests/fixtures/discovery/baseline.pcapng
discovery_post sessions
# 使用实际返回的编号，等 has_result 为 true 后取结果
discovery_post devices -H 'Content-Type: application/json' -d '{"session":1}'
discovery_post registers -H 'Content-Type: application/json' \
    -d '{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"area":"holding","limit":2}'
# 上一个任务结束且配置好网卡后再开始在线监听
discovery_post capture/start -H 'Content-Type: application/json' -d '{"duration":10}'
discovery_post sessions
```

上传、离线解析和实时监听共用一个任务名额，忙时返回 409。分块导入从 `uploading` 开始。受理解析后，状态从 `running` 转为 `completed`、`partial` 或 `failed`。用户停止时可经过 `stopping` 进入 `cancelled`。请分别检查任务状态和结果是否已封存。启用本地历史后，重启可恢复最近已保存的会话。中断的任务显示 `interrupted`，见第 2.6 节。

### 2.1 监听期间查看新增设备

启动监听后，建议每隔 500 ms 查询一次 `sessions`，按会话号找到任务。首次看到 `has_result=true` 或 `revision` 增加时，再用同一个会话号请求 `devices`。省略 `after_revision` 时返回最新的整份清单，可以直接替换上一版。每次都要检查任务状态，工作进程异常时可能只改变状态而不增加版本。

| 字段 | 含义 |
| --- | --- |
| `has_result` | `sessions` 返回的可读标记。首次发布之前为 `false`，此时 `devices` 返回 409 和 `no_result`。已经发布的空清单返回 200 |
| `duration` 和 `elapsed_ms` | 在线任务请求的监听秒数和从受理开始经过的毫秒数。使用单调时钟，结束后固定。包含启动和回收开销，可能稍大于申请时长 |
| `revision` | 会话内的结果版本，从 0 开始，每次成功发布加 1。两个接口查询之间可能产生更新，以 `devices` 实际返回的版本为准。版本增长也可能只是已有设备的统计发生变化 |
| `published_at` | 网关接收该版结果的 Unix 毫秒时间，尚无结果时为 0。设备的观测时间以 `first_seen` 和 `last_seen` 为准 |
| `final` | 工作进程是否成功封存了结果。运行中的快照为 `false`。收到停止请求后正常封存可以同时有 `state=cancelled` 和 `final=true`。若需要整个观察窗口，应检查 `state=completed` |
| `state` 和 `reason` | `state` 表示当前任务状态，`reason` 在 `sessions` 中查看。工作进程异常时保留已发布的最后一版，`final=false`。清单的 `partial` 字段另行表示丢包、截断或容量不足等质量问题 |
| `worker_usage` | 监督线程回收该任务的工作进程后，`sessions` 才会返回此对象。正常结束、超时和信号退出都可统计。运行中、仅上传后取消、复用已有结果等情形没有该字段，不能当作消耗为零 |

`worker_usage.cpu_us` 是本次工作进程的用户态和内核态 CPU 时间之和，单位微秒。它不含网关处理 HTTP、分块解码和写盘的开销。`worker_usage.peak_rss_kib` 取 Linux `wait4` 返回的内存高水位，单位 KiB，可能包含启动阶段继承的内存。评估整机余量时还要单独监控网关和系统。

在线 `devices` 同时返回 `session`、`state`、`revision`、`published_at` 和 `final`。离线导入仍在完成后一次性发布，版本信息在 `sessions` 中读取，设备清单继续与 CLI `--inventory` 兼容。

#### 长时监听与增量同步

一次监听由同一个工作进程维护 TCP 重组、事务匹配、读块计数和时间窗口。跨过 60 秒时继续使用原来的连接状态。任意时刻仍只有一个发现任务，启动长时监听前请安排好文件导入时间。

```sh
discovery_post capabilities
discovery_post capture/start -H 'Content-Type: application/json' -d '{"duration":28800}'
# 假设本次会话编号为 17，等 has_result 为 true 后首次取全量
discovery_post devices -H 'Content-Type: application/json' -d '{"session":17,"after_revision":0}'
# 假设客户端已经完整应用了第 3 版
discovery_post devices -H 'Content-Type: application/json' -d '{"session":17,"after_revision":3}'
```

| 返回的 `mode` | 客户端处理 |
| --- | --- |
| `reset` | 用本次完整清单覆盖本地缓存。首次请求、增量过大、旧版本已淘汰或会话结束后仍落后时会收到完整清单 |
| `delta` | 本次版本等于请求版本加一。按 `ip + port` 新增或整体替换 `devices`，按 `ip` 新增或整体替换 `hosts`，包含完整的该主机下层结构。保留其他行。计数为累计值，不能相加。诊断、VLAN、来源和质量标志按新值整份替换，省略的 `partial` 视为假 |
| `unchanged` | 版本相同，仅返回会话元数据。保留原清单，更新任务状态和封存标志。失败原因查 `sessions` |

只有本次更新成功应用后才能保存返回的 `revision`。串行拉取直到追上最新版本，网络重试可使用原游标。游标必须为非负整数，超过当前版本返回 409 `future_revision`。向文件会话传游标返回 400 `live_session_required`。网关重启后丢弃旧游标并重新核对会话。

网关从 `capabilities` 返回 `default_seconds=28800`、`max_seconds=604800`、`delta_history=8` 及 `max_delta_bytes=65536`。仅运行中的任务保留最近 8 次更新，每次增量正文最多 64 KiB。单次快照与可选增量共用 384 KiB 传递上限，空间不足时优先发送全量。结束后释放增量，最近 4 条会话仍可查询各自的最新结果。增量窗口不能用于按历史时间查询寄存器值。

`capabilities` 的 `snapshot_interval_ms` 和 `snapshot_max_interval_ms` 分别为 500 和 2000。默认在网卡打开并开始接收后约 500 ms 尝试发布首份快照。生成大结果时会延长两次尝试之间的等待时间，最长等待 2 秒。调度、处理和传输还会带来额外延迟。静默时首次可返回空清单，之后没有新报文就不重复发布。运行中查询不结算尚未收到响应的请求，也不会清空半条 TCP 报文。

下例使用上面的 `discovery_post` 函数及 `jq`，传入 `capture/start` 返回的实际会话号。即使任务没有生成任何结果，进入终态后也会结束轮询。

```sh
discovery_watch() {
    session_id=$1
    last_revision=0
    while true; do
        row=$(discovery_post sessions | jq -ce --argjson id "$session_id" \
            '.sessions[] | select(.session == $id)') || return 1
        revision=$(printf '%s\n' "$row" | jq -r '.revision')
        if [ "$revision" -gt "$last_revision" ]; then
            report=$(discovery_post devices -H 'Content-Type: application/json' \
                -d "{\"session\":$session_id}")
            last_revision=$(printf '%s\n' "$report" | jq -er '.revision') || return 1
            printf '%s\n' "$report" | jq '{session,state,revision,final,devices}'
        fi
        case $(printf '%s\n' "$row" | jq -r '.state') in
            running|stopping) sleep 0.5 ;;
            *) printf '%s\n' "$row" && break ;;
        esac
    done
}
discovery_watch 2
```

### 2.2 分块导入与恢复

`capabilities` 分别给出直传上限 `max_import_bytes`（1 MiB）、分块文件上限 `max_file_bytes`（200 MiB）和每块原始字节上限 `max_chunk_bytes`（512 KiB）。每块单独 Base64 编码，使用标准字母表和必要的 `=` 填充，不换行。单次请求最多 703148 字节，含 JSON。调用方应顺序发送，收到上一块的确认后再发下一块。

1. 调用 `import/start`，`filename` 是展示名，最多 255 个 UTF-8 字节，不能带路径。`total_bytes` 是正整数。`network` 和 `request_id` 各最多 64 个 UTF-8 字节，可以省略。网络标签区分同名地址所在的来源网络。未指定标签时使用空字符串。原始报文和目录路径均不会写入会话结果。
2. 从 `next_seq=0` 开始，`data` 为当前块的编码。`received_bytes` 只累计写入成功的原始字节。同序号同内容重传最后一块不会重复写。遇到响应丢失，可以直接重传该块，或使用相同 `request_id` 和相同元数据重试 `start`，按返回的 `received_bytes` 定位源文件，继续发送 `next_seq`。只对同一个未修改的文件沿用请求 ID。
3. 收齐声明的长度才能 `finish`。后台工作进程从头读取临时文件，`sessions` 的 `processed_bytes` 表示已读取字节，包含库预读。请以终态确认是否解析成功。完成时使用 `finish` 返回的 `session` 查询 `devices`，重复提交相同上传编号会返回相同结果编号。
4. `finish` 按网络标签、总长度和原始文件 SHA-256 查找仍在最近四条会话中的完整成功结果。命中后跳过解析，`reused=true`，上传记录为 `reused`，`result_session` 指向已有结果。直传记录也可供未指定网络的分块提交复用。文件名、块边界不影响匹配。已淘汰的结果不可复用，重复提交返回 404。独立调用 `import` 仍每次启动新任务。
5. 任一阶段均可将当前任务编号传给 `import/cancel`。上传连续 60 秒无新块，或从创建起超过 30 分钟，进入 `failed`，原因是 `upload_timeout`。查询、非法请求和重传旧块不延长空闲时间。取消、出错、复用、完成或进程退出后自动释放暂存文件。失败、取消或部分完成后可以重新上传。重启后无法续传。

以下示例依赖 Python 3 和 requests。沿用上面的 `TOKEN`，在 Neuron 所在主机运行。进度输出到标准错误，设备清单输出到标准输出。示例每次运行发起新请求，同一次传输遇到网络超时时重试原请求。

```sh
python3 - tests/fixtures/discovery/baseline.pcapng <<'PYTHON'
import base64, json, os, sys, time, uuid
from pathlib import Path
import requests

path = Path(sys.argv[1])
client = requests.Session()
client.trust_env = False
client.headers["Authorization"] = "Bearer " + os.environ["TOKEN"]
base = "http://127.0.0.1:7000/api/v2/discovery/"

def post(route, **data):
    for attempt in range(3):
        try:
            response = client.post(base + route, json=data, timeout=5)
            break
        except (requests.Timeout, requests.ConnectionError):
            if attempt == 2:
                raise
            time.sleep(0.5)
    if not response.ok:
        raise SystemExit((route, response.status_code, response.text[:200]))
    return response.json()

size = path.stat().st_size
p = post("import/start", filename=path.name, total_bytes=size,
         network="lab", request_id=uuid.uuid4().hex)
job = p["session"]
with path.open("rb") as f:
    f.seek(p["received_bytes"])
    while f.tell() < size:
        block = f.read(min(p["max_chunk_bytes"], size - f.tell()))
        if not block:
            post("import/cancel", session=job)
            raise SystemExit("源文件被截短，已取消上传")
        p = post("import/chunk", session=job, seq=p["next_seq"],
                 data=base64.b64encode(block).decode("ascii"))
        print(job, p["received_bytes"], "/", size, file=sys.stderr)

result = post("import/finish", session=job)["session"]
while True:
    row = next(r for r in post("sessions")["sessions"] if r["session"] == result)
    print(result, row["state"], row["processed_bytes"], file=sys.stderr)
    if row["state"] in ("completed", "partial"):
        print(json.dumps(post("devices", session=result), ensure_ascii=False))
        break
    if row["state"] != "running":
        raise SystemExit(row)
    time.sleep(0.2)
PYTHON
```

### 2.3 错误处理

| 输入情况 | 处理方式 |
| --- | --- |
| 上传字段、大小、Base64 或块长度非法 | 400 `invalid_upload`。检查文件大小、编码和剩余字节。超过 HTTP 请求体上限的请求可能在进入接口前被拒绝 |
| 跳号、重传更早的块 | 409 `unexpected_seq`，响应带 `next_seq`。用 `sessions` 核对 `received_bytes`，从该偏移继续 |
| 上一块内容不同、同一请求编号的元数据不同 | 409 `upload_conflict`。先核对源文件，必要时取消并换请求编号重传 |
| 数据不完整、已关闭、并行写入 | 分别为 409 `incomplete_upload`、`upload_closed`、`discovery_busy`。等待当前请求完成后检查任务状态 |
| 磁盘或单文件限额不足、目录不可用 | 分别为 409 `insufficient_storage` 和 500 `upload_unavailable`。检查服务目录权限、文件系统和可用空间。写入失败或重传时无法完整回读上一块会结束任务，查 `reason` 后重新开始 |
| 某条请求超时 | 按抓包时间，在同一连接处理下一条完整报文之前释放所有超过 10 秒的请求。正好 10 秒仍可匹配。超时请求计入 `expired_requests`，其中读请求也计入 `unanswered_reads`，不会重复统计 |
| 坏帧、其他 VLAN 的帧 | 跳过并继续。检查 `malformed_frames`、`skipped_vlan_frames`，不跨 VLAN 合并 |
| TCP 序号缺口、未超时的重复事务号 | 停止受影响的连接解析，其他连接继续。检查 `tcp_gaps`、`ambiguous_transactions`、`incomplete_streams` |
| 读到有效帧后文件尾损坏、部分帧丢失或超限 | 保留已有结果，任务为 `partial`，可继续调 `devices`。查看 `partial: true` 和 `diagnostics` 中的 `source_errors`、`dropped`、`limit_drops` 等。新增诊断计数为零时可省略 |
| 无法识别输入文件、链路类型不支持、全是坏帧 | 任务为 `failed`，没有可用结果。正常结束的静默监听仍允许返回空清单 |
| 工作进程异常退出或超时 | 任务为 `failed`，记录原因。若已有运行中快照，可按原会话号读取并显示“最后一次快照，未封存”。首次发布前就失败时，`has_result=false` |

### 2.4 按地址查看原始值

`POST /api/v2/discovery/registers` 与清单共用管理员权限。查询只读取会话内存，不连接设备。在线任务在首次发布后可查，离线任务在文件解析完成后可查。复用文件时使用 `import/finish` 返回的原结果会话编号。

| 参数 | 规则 |
| --- | --- |
| `session`、`device`、`port` | 必填。会话正整数、服务端 IPv4 字符串、TCP 服务端口 1～65535 |
| `unit`、`area` | 必填。站号 0～255。FC01～04 分别为 `coil`、`discrete`、`holding`、`input` |
| `start`、`limit` | 可选。按零基地址升序，从 `start` 含该地址开始。范围 0～65535，默认 0。每页默认 64 行，最多 128 行 |
| `revision` | 可选正整数。只接受当前快照版本。翻页时附上第一页的版本，防止不同快照混合 |
| `changed_only` | 可选布尔值，默认 `false`。为 `true` 时只返回有可比较变化的地址 |

示例中 `baseline.pcapng` 的第一页有两个字 `027E`、`41BC`，`total=3`、`next=102`。第二页返回 `CCCD`、`next=null`。无匹配值时返回 200 和空数组。只返回看到过的地址，稀疏数据不要自行补零。使用以下请求取第二页，编号和版本以实际结果为准。

```sh
discovery_post registers -H 'Content-Type: application/json' \
    -d '{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"area":"holding","start":102,"limit":2,"revision":1}'
```

| 返回数据 | 解释 |
| --- | --- |
| `session, source, state, revision, published_at, final` | 与该版本的清单同时发布。仅保留最新点位版本。故障时可读最近保留的快照，`final=false`。另查会话的 `reason` |
| `now, raw_at, first_seen, last_change` | Unix 毫秒。依次为网关查询时刻、最近响应时刻、最早响应时刻、最后一次可比较变化时刻。后三者使用观测源时间，未发现变化时 `last_change=null` |
| `total, next, changed_only` | 匹配总行数不受起始地址影响。`next` 是下页第一个已收录的地址，末页为 `null`。保持同样的筛选条件 |
| `registers[].address, raw, min, max` | 地址按协议偏移从 0 开始。字为保留前导零的四位大写十六进制，位为整数 0 或 1。极值为无符号整数。位区末尾的填充位丢弃 |
| `samples, steps, changes` | 覆盖此地址的成功响应数、可比较的相邻响应对数、其中原始值不同的次数。无有效比较时，零次变化不能证明它是常量 |
| `evidence` | 最新值来自哪个响应。含会话内唯一的 `response_id`、连接编号 `connection`、`client`、`client_port`、`transaction`、`function`、读块 `start, count` 和 `request_at`。相邻地址同毫秒或同事务号不足以证明两个字来自同一响应，应核对会话和 `response_id` |
| `partial, dropped_samples` | 会话范围的质量提示。清单不完整或地址容量不足时 `partial=true`。`dropped_samples` 是未收录的地址采样次数，重复读取同一遗漏地址会多次计数 |

地址按会话、服务端 IP 和端口、站号、区及偏移合并。值按响应时间取最新，同毫秒按解析顺序取最后一个。时间戳较早的迟到样本仍计入采样数和极值。每条连接的每个读块独立比较相邻的成功响应，合并到对应地址。重连、新读块、异常响应后的首条数据、同块时间倒退、已识别的坏帧或本连接失效事务后的首条数据不做跨段比较。已有正间隔时，本次间隔超过上一次有效正间隔的 3 倍会重新起算。读块明细容量用尽时仍更新原始值，缺少前序数据的读块不计算变化。网卡丢包统计不能定位每个缺失时刻，遇到质量提示时需要结合诊断核实。

会话可用点位表时，`sessions` 增加 `register_count` 和 `register_dropped_samples`。每个会话先到先保留最多 `capabilities.max_registers=2000` 个地址，达到上限后继续更新已有地址。每页上限见 `max_register_page`。点位被裁剪或无法封存时，正常结束的任务标记为 `partial`，保留可用的设备清单。现有 `devices` 字段和 CLI 输出不随点位容量改变。

| HTTP | 处理 |
| --- | --- |
| 400 `invalid_register_query` | 缺少定位参数、类型或范围错误、未知或重复字段 |
| 404 `unknown_session` | 会话不存在或已淘汰，刷新任务列表 |
| 409 `no_result` | 尚无清单。复用记录要跳转到原结果会话 |
| 409 `revision_changed` | 版本已变化。清空本次分页，重新取首页。持续更新时可以仅显示当前页，待封存后再获取所有页 |
| 409 `registers_unavailable` | 当前版清单可读，点位表缺失或校验失败。保留清单，在线时等下一版 |

### 2.5 用屏幕读数核查地址

三个查询都读取已发布的同一份会话数据，不产生设备流量。使用第 2 节的 `discovery_post` 和基准文件。以下示例假设首次导入的会话为 1，其他环境请替换会话编号和实际的 `registers[].raw_at`。

```sh
discovery_post snapshot -H 'Content-Type: application/json' \
  --data '{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"area":"holding","at":1797213794037}'
discovery_post changes -H 'Content-Type: application/json' \
  --data '{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"from":1797213794000,"to":1797213795000}'
discovery_post match -H 'Content-Type: application/json' \
  --data '{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"window_ms":0,"readings":[{"id":"r1","value":"6.38","at":1797213794037},{"id":"r2","value":"23.6","at":1797213794037}]}'
```

基准文件只含一次成功响应，偏移 100～102 为 `027E 41BC CCCD`，变化列表为空。读数 6.38 命中 100 的 INT16 × 0.01，正数同时可按 UINT16 解释。23.6 首选 101 的 FLOAT ABCD，另有 100 的 FLOAT CDAB，误差约 0.0988。同一观测能支持多个解释，仍需用其他时刻或工程资料确认。见[实际返回](discovery-frontend/responses.json)中的 `file.snapshot`、`file.match` 和 `live.changes`。

**时间和覆盖范围**

- 使用 Unix 毫秒。在线 `clock_source=gateway`，离线 `clock_source=capture`。文件时间可能与网关的 `now` 相差很大。不会自动校准照片时钟。指定 `revision` 后若版本变化，返回 409 `revision_changed`。只缓存每个会话最新版。
- 每个会话按解析顺序保留最近 `max_history_samples=6000` 条地址样本。每次读 3 个字计 3 条，同值也计。只有一个每 100 ms 读 3 个字的读块时，约能回看 200 秒。会话越繁忙，覆盖时长越短。这是默认的内存查询范围。需要更早的数据时可显式请求 `archive=true`。
- `sessions` 的 `history_samples` 和 `history_evicted` 分别统计内存保留数和已移出内存的样本数。历史查询的同名字段按请求所选范围计数。历史查询另有 `evicted_through`，表示全会话被覆盖样本的最大时间，尚未覆盖为 null。查询左边界不晚于该时间，或低频点位在目标时刻所需的前一次读值已经被其他地址挤出时，保守标记 `history_truncated=true`、`partial=true` 和 `in_gap=true`。正常滚动不改变会话完成状态及地址累计统计，`dropped_samples` 单独报告超出地址上限等实际损失。
- `in_gap` 还表示选中范围与已知采样断档相交。间隔超过此前有效周期的 3 倍、读块异常响应或相关流解析中断后，不跨缺口计算变化。在线预览检测到内核丢包计数变化时，下一次针对同一读块的取值中断连续性。内核不提供丢包对应的精确地址和时刻，无法追溯重建缺失样本。结合清单诊断和 `partial` 判断，不能从空列表推断设备一直没有变化。

**查询规则**

| 路径 | 范围与返回 |
| --- | --- |
| `snapshot` | 需指定 `area`、`at`。按零基地址升序分页，`start` 含起点，默认 64 条，最多 128 条。只给出不晚于目标时刻的值，相同时间取后收到的响应。样本已滚出时，仅可使用不晚于目标时刻的地址最新值。无法证明有值则省略。每行给出 `observed_at`、`response_id`、最近可知的变化时间 `changed_at` 或 null。恰有采样或处于连续两次读取之间时 `observed=true`，其他时刻显示旧值并标出时间 |
| `changes` | `from` 和 `to` 都含端点，省略 `area` 查询全部区。按时间、响应编号、地址排序。`kind=value` 有 `prev` 和 `raw`，仅比较同连接同范围的连续读。`kind=gap` 给出前次时间 `prior_at` 和恢复时间 `at` 及恢复值，不推断断档中间发生了什么。事件按恢复时刻归页。缺口内部可能只有 `in_gap=true`。不解析写事件。`limit` 同上，非零 `cursor` 必须带版本 |
| `match` | 仅搜实际保留的 holding 和 input 样本，可用 `area` 限定其中一个。请求体最多 16 KiB。每次 1～50 条读数，每条 `id` 在本次请求中唯一，1～64 字节，`value` 为十进制字符串，可带负号和小数，去除负号后最多 32 个字符。前后各 `window_ms` 毫秒，默认 5000，范围 0～60000。默认整数精确匹配，小数容差为一个末位。非负数值 `tolerance` 和 `window_ms` 可在顶层指定或由单条读数覆盖 |

整数试 INT16、UINT16、INT32、UINT32，默认倍率 `[1,0.1,0.01,0.001]`，可用顶层 `scales` 指定 1～4 个不同的正数，最大 1e9。FLOAT 不乘倍率。16 位试 AB 和 BA，32 位试 ABCD、CDAB、BADC、DCBA。只拼同一响应里相邻的两个字。等值的无符号解释放在 `also`。同一地址、类型、字序和倍率只保留最接近的证据，按误差、距目标时刻的时间差等排序。每条最多 50 个候选，超出时 `truncated=true`，与历史覆盖标志分开。全局同时处理一个匹配请求，多余请求返回 409 `match_busy`，稍后重试。参数错误统一返回 400 `invalid_history_query`，其他错误同 2.4。


### 2.6 跨重启保留和查询历史

NeuronEX 的 `run/neuron/persistence` 可能是符号链接。发现存储会拒绝跟随默认目录的末级符号链接。部署前创建服务账号私有的 `data/neuron/discovery` 目录，在启动 NeuronEX 时用 `NEURON_DISCOVERY_STORAGE` 指定它的真实绝对路径，并确认 `history_persistence=true`。

启用发现模块后，Neuron 默认在已有的 `persistence` 目录下创建 `discovery/`。可在启动前设置 `NEURON_DISCOVERY_STORAGE=off` 关闭写盘，也可设置为服务账号独占、已存在的绝对目录。目录建议 0700，文件创建为 0600。目录不可用、权限过宽、被其他实例锁定或序号损坏时，`capabilities.history_persistence=false`，仍可以在内存中发现和查询。目录存有现场地址、原始数值、导入文件名和网络标签，按敏感数据管理。禁止将其指向共用目录。文件按本地构建格式校验，不支持跨架构迁移。

- **保存范围**　最近 4 个会话，每会话只保存最新检查点和滚动样本。单会话数据上限 64 MiB，四份最多 256 MiB，另需一个小于 1 MiB 的临时检查点及序号文件。原始抓包不进入历史目录，分块上传的临时空间单独计算。创建归档要求能容纳整份样本文件并余留 16 MiB，后续定期检查余量。存储不可写时优先保留内存查询。
- **恢复范围**　任务启动后先保存中断标记。监听产生首版后尝试保存，有变化时约每 30 秒再保存，结束时保存最终状态。检查点按临时文件、同步和原子替换提交。恢复只读成功提交的版本，未保存的变化可能丢失。重启不自动续传、重放或监听。未完成的任务为 `state=interrupted`、`reason=gateway_restart`、`final=false`。若 `has_result=true`，可查看最后快照。分块上传需重新开始。已经成功的导入可跨重启按原规则复用。
- **时间与容量**　`retention_seconds=604800` 从最后一次成功保存起算，按网关时钟判断，过期的会话不再列出，启动时或槽位复用时清理文件。新建第 5 个会话也会淘汰最旧的。内存留最近 6000 条，磁盘额外最多 `max_archive_samples=2048000` 条，以 1000 条为一页滚动。500 个地址每秒各采一次时，约能保留 68 分钟原始样本。7 天是会话可见时间上限，不保证全程有值。
- **故障隔离**　工作进程通过本地非阻塞管道发送即将移出内存的样本。监听不等待磁盘，离线导入允许短暂等待。管道拥堵或写入失败时停止追加，保留最新点位与最近样本。存储线程写盘、同步和查询读盘均在会话锁外进行。磁盘长时间阻塞仍可能延迟任务结束或服务关闭。单份检查点损坏时跳过该会话，历史页在请求时验证。

| `sessions` 字段 | 页面处理 |
| --- | --- |
| `restored`、`saved_revision` | 标出从磁盘恢复的会话。null 表示还没有成功保存，0 表示仅保存了任务信息。恢复后清除客户端旧游标，重新同步 |
| `archive_available`、`archive_samples` | 该版本是否已具备查询归档的条件及预计可额外查询的样本数。运行中可能暂时落后，实际以查询校验为准 |
| `storage_error` | 最近检查点保存失败或终态归档不完整。结果仍可查询，需提示保存受限，结合 `history_truncated` 判断时间覆盖 |

`snapshot`、`changes`、`match` 支持请求可选布尔值 `archive`，默认 false。显式传 true 才会按该版本合并内存与更早的样本。返回的 `archive` 是请求范围，`history_samples`、`history_evicted`、`evicted_through` 按这个范围重算。换范围时从第一页开始。单次查询至多顺序读取一份样本文件，按页处理。建议在用户主动回看时调用，避免轮询归档。

| 返回 | 操作 |
| --- | --- |
| 409 `archive_busy` | 已有一个归档读取，稍后重试 |
| 409 `archive_unavailable` | 页缺失、尚未写入、已滚动或校验失败。刷新任务和版本，必要时明确切换到最近样本 |
| 400 `archive_window_too_wide` | 合并后，变化和断档事件或命中时间窗的字样本及相关断档超过 6000 条。缩小时间范围、区或单次读数窗口。调整分页大小无法解决 |

### 2.7 用同一显示项的多次读数缩小候选

`capabilities.match_same_point=true` 时，可以把同一显示项的 2～50 次读数一起提交。示例取自[重启后实测响应](discovery-frontend/persistence.json)，将会话号和定位信息替换为现场值。

```sh
discovery_post match -H 'Content-Type: application/json' -d '{
  "session":1,"device":"127.0.0.1","port":17502,"unit":1,"area":"holding",
  "archive":true,"same_point":true,"revision":1,"window_ms":0,"tolerance":0,
  "readings":[
    {"id":"value","at":1700000000001,"value":"6.38"},
    {"id":"next","at":1700000000003,"value":"6.39"}
  ]
}'
```

- 各时间窗包含端点，必须互不相交，避免同一个响应重复作证。时间窗相交返回 400 `invalid_history_query`。照片时间有偏差时可扩大窗口，同时拉开拍照间隔。独立搜索多个不同显示项时省略 `same_point`，原有 `results[]` 不变。
- `consensus.candidates` 只列出同一区、偏移、类型、字序和倍率至少命中两轮的解释。先在全部样本上汇总，再限制到 50 个。单轮前 50 名之外的地址仍能入选。按命中轮数、命中读数的不同数值个数降序，再按平均绝对误差、平均时间偏差升序，最后按地址和解释顺序排序。
- 示例首选为 holding 偏移 400、INT16、AB、倍率 0.01。两个响应 1、3 均命中，UINT16 也能解释。每项返回 `matched`、`distinct_values`、`support_ratio`、`mean_error`、`mean_offset_ms` 和按提交顺序排列的 `response_ids`，未命中的位置为 null。分母 `consensus.readings` 包括没有样本的窗口。超出数量上限时 `consensus.truncated=true`。
- `support_ratio` 仅为实测命中比例。恒定值、时钟误差、缺口、相同曲线和符号位歧义都可能带来多个候选。页面显示“命中 2/2 轮，2 个不同读数”，保留证据供人复核，不能自动确认业务含义或创建点位。

## 3. 如何解释结果

`POST /api/v2/discovery/devices` 对运行中快照和封存结果均返回两种视图。原有的 `devices` 仍按服务端 IPv4 和 TCP 端口去重，每行保留 `port_state`、`protocol`、`units`、`matched_reads` 和 `exceptions`。新增的 `hosts` 按设备展开，适合查看同一台设备的多个服务和原采集客户端。两种视图来自同一批事务，请勿相加。

### 3.1 设备、端口、站号和客户端

以下是 [完整回环样本](../tests/fixtures/discovery/baseline.pcapng) 的层级，端口 42424 属于原采集程序。

```text
hosts[]               127.0.0.1
  services[]          tcp / 17502   modbus-tcp
    units[]           站号 1
      clients[]       127.0.0.1
        connections[] 连接 1，源端口 42424
          blocks[]    FC03，holding，偏移 100，数量 3
```

| 字段 | 如何使用 |
| --- | --- |
| `source`、`vlan_ids` | `live` 或 `file`。第一条结构有效的 TCP 帧确定本次会话的 VLAN 域，最多两层，从外到内排列。无标签或没有有效 TCP 帧时为 `[]`。其他 VLAN 的帧计入 `skipped_vlan_frames`。不同会话中的同一个 IP 需要单独核实身份 |
| `hosts[].ip`、`services[].port`、`transport` | 会话内按设备 IP 合并，端口属于设备。完成握手即可形成候选服务，此时站号列表可为空。文件中 `open` 只说明捕获当时有连接证据 |
| `protocol` | 仅在同一 TCP 连接内唯一配对、站号、功能码、长度和时间窗校验通过后确认。仅有请求时为 `null`。若多个连接证实同一服务有不同协议，则服务返回 `protocol=null` 和 `multiple_protocols=true`，查看各连接的 `protocol` |
| `units[].unit`、`clients[].ip`、`connections[].connection` 和 `port` | 站号下按原采集客户端 IP 归并。每次连接有会话内唯一编号和源端口。重连复用端口也会分开计算。同一连接访问多个站号时，各站号下可出现同一个连接编号 |
| `blocks[]` | 按连接、站号、功能码、数据区、零基起点和数量归并。FC01～04 分别对应 `coil`、`discrete`、`holding` 和 `input`。异常响应可确认协议和请求范围，无法证明地址可读。只有 `matched_reads > 0` 才有成功读取证据 |

### 3.2 通信统计

下表是各字段的计算方式。所有时间取自报文捕获时间，回放速度不影响结果。

| 范围 | 字段 | 口径 |
| --- | --- | --- |
| 设备至读块各层 | `first_seen`、`last_seen` | Unix 毫秒。设备和服务统计握手完成与后续携带数据的帧。中途加入的端点以首次配对请求开始。站号、客户端、连接及读块取已配对事务中最早的请求和最晚的响应 |
| 设备至读块各层 | `matched_reads`、`exceptions` | 分别累计成功读次数和合法协议异常次数。重传不重复计数。超时、错站号、错误长度和缺段走诊断 |
| 读块 | `exception_codes` | 按十进制异常码累计，例如 `{"2":1}` 表示收到一次异常码 2 |
| 读块 | `timing_samples` | 最近完成的最多 128 个有效配对，含合法异常响应。累计次数和首末时间覆盖整个会话 |
| 读块 | `poll_interval_ms` | 将窗口内的请求按时间排序，取相邻请求时间差的中位数。少于两次配对返回 `null`。漏响应可能使观测周期偏大 |
| 读块 | `response_time_ms` | 每次配对用完整响应到达时刻减完整请求到达时刻，再取中位数。两个中间值取平均，可以出现 0.5 ms。同一毫秒内完成返回 0 |

例如，同一读块的请求分别在第 0、100、301 毫秒到达，响应在第 5、103、318 毫秒到达。第二次为异常码 2。结果为 2 次成功、1 次异常，轮询周期中位数为 150.5 ms，响应耗时中位数为 5 ms。即使另一个客户端同时在读同一段地址，也不会改变这组统计。

### 3.3 输入与容量边界

- 支持 Ethernet、IPv4、连续 TCP 分段、合包及已接收字节重传。允许不同请求的响应顺序变化。TCP 字节流有缺口时停止受损连接。IPv4 分片计入 `malformed_frames`。
- 对已有长连接，从 TCP 段边界尝试识别读请求，前缀可以跨连续分段。只有看到可配对的双向事务才发布端点。不会主动连接设备，也不会根据端口号猜测协议。
- 并发连接上限 128，服务端点上限 256，每条 Modbus TCP 连接最多 16 个待匹配事务，响应时间窗 10 秒。连接表满且出现新连接时，回收按抓包时间至少 120 秒没有通信的最旧连接，记录 `diagnostics.evicted_flows`。没有合适的连接时保留活跃连接，记录 `limit_drops`。
- 每个会话保存最多 512 条读块明细。容量满时优先淘汰已关闭连接中观测时间最早的明细，记录 `diagnostics.evicted_blocks`。活跃连接的已有明细继续更新。无可回收明细时新读块只更新设备和服务汇总，增加 `limit_drops`。若序列化结果接近 384 KiB 上限，优先保留端点，`diagnostics.truncated_blocks` 给出额外裁掉的读块数。发生回收、丢弃或裁剪时返回 `partial=true`，下层明细加总可能小于上层汇总。
- `devices` 只展示读块和统计。`registers` 只展示已观测到的地址及原始值。按时刻查值、查询变化和读数匹配使用独立接口。未观测地址及业务含义保持未知。

### 3.4 用同一份文件复核

```sh
sample=tests/fixtures/discovery/baseline.pcapng
build/discovery/neuron-discovery-replay --inventory "$sample"
build/discovery/neuron-discovery-replay "$sample"
```

第一条命令与 REST 文件导入返回同一份清单。第二条保留 CLI v1 的 `reads` 和 `registers`，现在两条路径都支持长连接中途加入及 FC01～04。位区从低位开始取值，裁掉末字节的填充位。字区按原始顺序输出四位十六进制字符串。原始回放上限为 8192 次读、累计 65536 个字或位，与清单明细独立计量。命令行有可用结果即返回 0，务必同时检查 JSON 中的 `partial`。

## 4. 业务隔离和验收

[任务管理](../src/discovery/session.c) 单独使用锁和监督线程，小文件和结果用匿名内存文件传递，[分块导入](../src/discovery/upload.c)使用匿名磁盘文件和增量摘要。每次只解码并写入一块，写入期间查询和取消仍可用。文件解析在独立子进程执行，不经过南向驱动、配置数据库或消息队列。[子进程](../src/discovery/worker.c) 以 nice 19 运行，限制 Release 地址空间 96 MiB、每个输出文件 384 KiB、文件描述符 32。在线任务到期另留 2 秒收尾，文件任务限 10 秒。取消后留 500 ms 正常退出，超限只终止本次子进程。主进程不会自动重试失败任务。

文件和 60 秒以内的监听仍有累计 5 秒 CPU 硬限。更长的监听采用[持续预算](../src/discovery/budget.h)。监督线程约每 250 ms 读一次该子进程的 CPU 时钟，初始余量 5 秒，每秒恢复 50 ms，余量上限 5 秒。耗尽时结束该任务。内核另设累计 CPU 时间上限为 5 秒加监听时长的 5% 向上取整。允许短时突发，无法保证任意一秒内占用低于 5%。

长时任务没有新结果时，工作进程约每秒发送一次心跳。心跳不生成新版本。连续 5 秒没有收到完整快照或心跳时，监督线程终止并回收该工作进程。预算及心跳参数可查 `long_job_cpu_percent` 和 `long_job_stall_ms`。

[清单快照](../src/discovery/result_io.c)使用一个待接收的匿名内存文件，与最终结果分开。工作进程完整写入后才标记可读，未被取走时跳过本轮发布。监督线程复制并校验大小和边界后才替换缓存。查询复用已发布的数据，不向工作进程发起解析请求。在线清单和最终结果各自受 384 KiB 限制。REST 插件关闭时先停止受理发现任务并回收当前工作进程，再停止 HTTP 服务。

| 原因 | 建议检查 |
| --- | --- |
| `worker_unavailable`、`worker_limits` | 同目录可执行文件、运行权限、系统资源限制 |
| `interface_unavailable` | 指定网卡、接口状态和子进程的捕获权限 |
| `unsupported_capture`、`invalid_or_limited_capture` | 检查文件头、链路类型、有无有效帧、是否在发现端点前已超出连接上限 |
| `worker_terminated`、`timeout`、`worker_output_failed` | 子进程信号、CPU 时间、运行库和结果大小。先缩小文件或缩短观察时间再单独重试 |
| `worker_stalled`、`worker_cpu_limit`、`worker_clock_failed` | 分别表示长时心跳超时、持续 CPU 预算耗尽和无法读取工作进程 CPU 时钟。检查系统调度、镜像负载和进程时钟访问条件。最近成功发布的清单仍可查，需标注未封存 |

点位表和历史一起传输。在线预览与最终结果使用独立匿名内存文件，各自上限 384 KiB，离线只用最终结果文件。清单提交标志同时说明对应点位表是否写入成功，避免新清单误用旧值。监督线程在释放预览槽前复制并校验记录。每个会话最多保留一份点位表，淘汰和关闭时释放。查询最新地址时持锁复制一页，查历史时复制同版本的有效行与样本。释放锁后再计算和编码 JSON。

执行 `ctest -R '^discovery_' -V` 可运行七组本地测试。

- `discovery_replay` 校验原始值和两份基准样本。`discovery_inventory` 校验层级、时间、超限和文件导入与 CLI 的一致性。
- `discovery_adapter` 验证同端口多协议和连接状态隔离。将同一份带时间戳的样本分别送入模拟在线循环和文件循环，比较点位表及剔除 `source` 和 `diagnostics.dropped` 的清单。测试协议不随产品发布。
- `discovery_snapshot` 覆盖未写完的快照、慢读者、容量边界、点位写入失败和最终结果隔离。`discovery_registers` 走实际工作进程和会话查询，校验原始字、位、分页、重叠地址、乱序与容量。还覆盖同毫秒往返变化、读块断档、环形保留、候选排序与跨响应拼接拒绝。
- `discovery_storage` 用 206 万条合成样本验证滚动和时间边界，并覆盖重启、历史查询、损坏、目录锁、空间降级和过期。`discovery_registers` 还校验多次读数、符号位变化、候选截断及窗口冲突。
- `discovery_upload` 检查磁盘不足、短写、写入途中取消、自动超时和反复关闭重开的文件描述符回收。该测试将空闲超时缩短到 250 ms。

在支持非特权用户命名空间的 Linux 测试机运行以下命令。需要 Python requests、iproute2 和 util-linux。脚本只接受仅有回环网卡的网络命名空间，用临时配置和新密钥启动模拟器、网关及 Modbus TCP 驱动，无需实物 PLC。

```sh
unshare --user --map-root-user --net -- python3 -B tests/fixtures/discovery/test_isolation.py build/discovery --cpu-fault
unshare --user --map-root-user --net -- python3 -B tests/fixtures/discovery/test_restart.py build/discovery
```

`test_restart.py` 在临时网关中分别验证突然退出和正常关闭，检查监听中断、文件历史恢复、同一点读数匹配、文件复用、会话淘汰及归档损坏时的内存查询。

`test_isolation.py` 分别以本机 JWT 和 `--disable_auth` 启动全新的 Neuron。第一轮检查 14 个入口均拒绝普通账号和无令牌调用，第二轮使用无令牌请求。脚本覆盖后端行为，NeuronEX 的角色转发需另外验证。

两轮均验证分块恢复、重复文件、网络隔离、错误文件、取消和匿名文件回收。容量用例连续导入 8 份清单，每份 256 个端点、512 次读取。达到输出上限时，检查 `partial` 和 `truncated_blocks`、保留的设备摘要、重复查询一致性及最近 4 条会话的淘汰顺序。

第二轮额外生成 200 MiB 测试文件，包含 288000 组 Modbus TCP 读请求及响应和其他以太网帧。抓包时间覆盖 8 小时，轮询间隔 100 ms，响应时间 5 ms。准备至少 512 MiB 可用磁盘空间。脚本用 400 块上传，核对解析进度、首末时间、最近 128 个计时样本、与 CLI 逐字段一致的清单和文件描述符释放。上传期间使用另一个 HTTP 连接每隔 50 ms 调用一次 `read`，同时检查驱动错误计数和读取次数。每上传 10 MiB 采样一次网关进程 RSS，要求采样极差小于 32 MiB。该指标不包含子进程或系统文件缓存。

每轮以 100 ms 周期采集模拟器锯齿波。首份快照出现后，第二个采集节点才开始访问模拟器的另一个回环地址。3 个客户端并发查询共 105 次，验证监听期间能看到新增地址、版本递增、同一版本清单一致。强杀或挂起工作进程后检查最后的快照仍可读取。关闭测试分别记录发现工作进程回收和整个网关退出的时间，共用 8 秒的测试时限。

测试还核对客户端、读块及轮询周期，覆盖同一事务号 12 秒后重用、坏帧、截断文件、单连接缺段、过大输入、并发拒绝、主动取消、工作进程文件缺失和任务重试。驱动计数和 REST 读数分别验证。REST 请求间隔不能代表每次 PLC 采集的时延。上线前仍需在目标网关、目标网卡和实际镜像负载下比较开关发现时的采集周期分布、失败率、CPU、内存和北向积压。

[采集隔离压测与实测记录](device-discovery-pressure.md)介绍如何独立计时 Modbus 驱动轮询、核对 MQTT V2 实际送达、复现高频和故障场景。测试用计时插件需要显式构建，只替换临时目录中的插件副本。

## 扩展被动协议

在 [协议接口](../src/discovery/protocol.h) 中查看 `discovery_adapter` 的定义。新适配器在 `src/discovery/protocol/` 实现 `probe`、`frame_size`、`decode` 和可选的 `finish`，在 [协议清单](../src/discovery/protocol/catalog.h) 注册，并加入 `neuron-discovery-core`。沿用 [适配器测试](../tests/fixtures/discovery/test_adapter.c) 验证连接状态隔离。南向采集驱动无需为被动解析作改动。
