# 设备发现接口与任务同步

[发现功能与部署](../device-discovery.md) · [示例响应](responses.json) · [重启与同一点多轮查询](persistence.json) · [TypeScript 类型与合并逻辑](sync.ts)

## 1. 请求地址与权限

所有接口使用 **POST**。除小文件直传外，请求参数用 JSON 对象。无参数时可不传请求体。成功响应是 JSON 对象，发现页面客户端直接返回解析后的对象。没有统一的 `data` 包装或推送订阅。点位查询提供 `now`。`registers`、`snapshot` 和 `changes` 支持分页。

| 调用位置 | 获取任务列表的写法 |
| --- | --- |
| Dashboard 的 `discoveryClient()` | `client.post('sessions')` |
| 通过 NeuronEX 管理入口 | `POST /api/neuron/discovery/sessions` |
| 直连独立 Neuron 联调 | `POST /api/v2/discovery/sessions` |

本地 Dashboard 的 `src/views/neuron/discovery/api.ts` 复用 `countBaseURL`，以独立 fetch 客户端处理令牌、代理路径和取消。`useDiscovery.ts` 负责轮询、分页和会话切换。

**权限验收**　独立 Neuron 启用鉴权时，使用本机管理员登录取得 Bearer 令牌。NeuronEX 托管且后端使用 `--disable_auth` 时，限制后端直连，并在代理逐项验证匿名、查看者和管理员的权限。现有 `scan/tags` 的查看者例外不适用于发现。

**联调环境**　构建开启 `ENABLE_DEVICE_DISCOVERY`，安装同版本工作进程。用合成文件验证代理的请求体上限与日志脱敏，前端埋点仅记录会话、阶段和错误码。网卡、临时目录和权限设置见[部署说明](../device-discovery.md)。

## 2. 已实现的 14 个接口

表中路径相对上面的 `discovery/`。示例编号只在对应会话内使用，实际取服务返回值。

| 路径 | 请求 | 响应及用途 |
| --- | --- | --- |
| `capabilities` | 无 | 读取协议、时长、网卡、任务数和文件限制。自动模式返回 `interfaces`，`modbus_interfaces` 仅提示优先顺序 |
| `sessions` | 无 | `{"sessions":[...]}`，最近 4 条，新到旧。空列表也是成功 |
| `capture/start` | 固定模式传 `{"duration":30}`。自动模式有多张网卡时须同时传 `interface` | 返回 `{"session":6}` 后轮询。显式时长为 1～604800 秒。省略时长默认 8 小时 |
| `capture/stop` | `{"session":6}` | `{"sessions":[...]}`，仅含指定任务。收到 `stopping` 后继续查终态 |
| `import` | 原始文件字节，`application/octet-stream` | `{"session":1}`，受理后查询解析进度。不要用 FormData 或把字节包进 JSON |
| `import/start` | `{"filename":"sample.pcapng","total_bytes":772,"request_id":"sample-001","network":""}` | `{"session":2,"next_seq":0,"received_bytes":0,"max_chunk_bytes":524288}`。同一请求可返回已有上传进度 |
| `import/chunk` | `{"session":2,"seq":0,"data":"YWJj"}`，其中 `YWJj` 仅表示三个示例字节 | 响应与 `import/start` 同形。按服务端确认的下一序号和字节偏移继续 |
| `import/finish` | `{"session":2}` | `{"session":1,"reused":true}` 或 `{"session":2,"reused":false}`。后续查询用响应中的编号 |
| `import/cancel` | `{"session":2}` | 上传或解析时取消，响应同停止。未提交的上传用上传编号，不能取消原复用结果 |
| `devices` | `{"session":6}`。在线可加 `"after_revision":1` | 省略游标返回最新完整清单。带游标时检查 `mode`。文件会话仅支持全量 |
| `registers` | `{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"area":"holding","start":100,"limit":2}` | 按零基地址返回最新原始值和采样证据。翻页传 `start=next` 和同一 `revision`，可选 `changed_only=true` |
| `snapshot` | `{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"area":"holding","at":1797213794037}` | 给出该时刻及之前的最后观测值。翻页用 `start=next` 和同一 `revision` |
| `changes` | `{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"from":1797213794000,"to":1797213795000}` | 按时间返回读值变化与缺口。翻页用 `cursor=next` 和同一 `revision` |
| `match` | `{"session":1,"device":"127.0.0.1","port":17502,"unit":1,"window_ms":0,"readings":[{"id":"r1","value":"6.38","at":1797213794037}]}` | 根据读数查实际采样，返回地址、类型、字序、倍率、误差和响应编号 |

**能力判断**　自动模式有多张可用网卡时，`interface` 可能为空，先检查 `interfaces`。无可用网卡仍允许离线导入。显示 `protocols`，老版本可回退到 `protocol`。当前 `active_probe=false`，`max_jobs=1`。前端的文件大小和监听时长校验使用服务返回的数值。不要用创建任务来试探功能是否可用。

### 点位详情 FE-07

- 能力包含 `max_registers` 和 `max_register_page` 时开放点位详情。已有点位表的会话行有 `register_count` 和 `register_dropped_samples`，前者为本次会话全部地址数。零条数据是有效结果。复用时取 `result_session`。
- 从清单提取服务端 `device`、`port`、`unit`、`area`。区名为 `coil, discrete, holding, input` 中的一个。按站号和区域合并多个客户端的同地址样本。点击读块时可传起点并按块尾过滤，返回行可能来自其他重叠读块。
- `start` 是包含在查询内的协议偏移。默认从 0 开始，每页默认 64 行，上限 128。筛选后总数见 `total`，`next=null` 表示结束。翻页使用 `start=next` 和首版 `revision`，保持其他条件不变。版本变化返回 409 `revision_changed`，清空旧分页后重取首页。在线快照更新较快时只更新可见页，封存后可稳定翻页。
- 每行展示 `address, raw, raw_at, first_seen, last_change, samples, steps, changes, min, max`。字保留四位十六进制，位为数值 0 或 1。极值为无符号整数。没有可比较变化时 `last_change=null`。设置 `changed_only=true` 可筛选发生变化的地址。变化次数按同连接、同读块独立比较。时间为 Unix 毫秒，`raw_at` 是最后一次观测时间。
- 展开 `evidence` 可查看最新响应的客户端、连接、事务、读块和请求时刻。用同会话的 `response_id` 判断两个地址是否来自同一次响应。切勿自行推断业务含义。原始值不进入日志或埋点。
- `partial=true` 或 `dropped_samples>0` 时展示覆盖不完整。达到会话 2000 地址上限时继续更新已有地址，遗漏计数按采样次数累计。工作进程故障时标明最后快照的 `final=false`。409 `registers_unavailable` 只影响点位表，设备清单仍可显示。请求参数错误返回 400 `invalid_register_query`。
- 示例见 `file.firstPage`、`file.lastPage`、`unconfirmed.registers`、`partial.registers`、`live.registers` 与 `live.revisionChanged`。

### 时间核查和候选搜索 FE-08

在点位详情提供三个操作。以 `max_history_samples`、`max_match_readings` 判断功能是否可用。用户主动查询，切换设备、会话和版本时丢弃旧请求的结果。匹配无需随清单轮询。

1. **回看时刻**　文件默认选目标点位的 `raw_at`。时间用 Unix 毫秒，`clock_source=capture` 是抓包机时钟，`gateway` 是网关时钟。保留原始时间显示，`now` 仅用于估计时差。传 `area, at`，分页用 `start, limit, revision`。`values[]` 给出 `observed_at`、`changed_at` 及原始值，`observed=false` 时显示「沿用上次采样」。目标早于首次采样时省略该地址。
2. **查看变化**　传含端点的 `from, to`。可以省略 `area` 查看所有区。事件按观测时间排序，同毫秒可有多条，不能按时间合并。`value` 展示 `prev → raw`，`gap` 标出从 `prior_at` 到 `at` 的中断和恢复值。非零 `cursor` 必须附带 `revision`。翻页默认 64 条，上限 `max_register_page`。版本变化时重新取首页。
3. **输入屏幕读数**　`readings[]` 每个读数有唯一 `id`（1～64 字节）、十进制字符串 `value` 和 `at`。保留末尾零，`"6.38"` 的默认容差是 0.01，`"6.380"` 是 0.001。整数要求相等。顶层或单条可传非负 `tolerance`、整数 `window_ms`，单条优先。默认前后各 5000 ms，0 要求时间完全相同。只查 holding 和 input。顶层 `scales` 可替换默认整数倍率 `[1,0.1,0.01,0.001]`，不重复且大于 0、最多 1e9。请求体不得超过 16 KiB。上限参照 `max_match_readings`、`max_match_scales`、`max_match_window_ms` 和 `max_match_candidates`。请求按网关串行，409 `match_busy` 时保留输入并提示稍后重试。400 `invalid_history_query` 时修正参数。

- 在 `results[]` 按 `id` 找对应读数，展示全部 `candidates`。每行展示区、偏移、类型、等值解释 `also`、字节序、倍率、还原值、观测时刻、误差和响应编号。按后端顺序展示，`truncated=true` 提示缩小容差或时间窗。禁止将首选自动认定为工艺变量。屏幕输入和采样值都不进入埋点。
- 任务行的 `history_samples` 和 `history_evicted` 表示全会话保留和覆盖的地址样本数。每次读 3 个字计 3 条。默认查询内存中最近 6000 条。指定 `archive=true` 时，查询结果中的同名字段按合并范围重新计算。历史查询的 `evicted_through` 是被覆盖样本的最大时间。查询与已覆盖区间相交会返回 `history_truncated=true`。出现 `in_gap`、`history_truncated`、`partial` 或任务失败时明确标示，缺失数据不能判为值未改变。匹配还要看每条读数的覆盖标志。
- 示例 `file.snapshot`、`file.match` 来自同一基准文件，读数搜索传 `window_ms=0`。对照 `live.registers`、`live.snapshot`、`live.changes` 核对封存版本。变化事件不含写请求。


### 已保存历史与同一点多轮核对

- `capabilities.history_persistence=true` 表示存储目录可用。每份归档最多 `max_archive_samples=2048000` 条，随采集速率滚动。任务保留上限为最近 4 个和 `retention_seconds=604800` 秒，不能据此推断样本能覆盖 7 天。
- `sessions[].restored` 表示从检查点恢复。`saved_revision` 为 null 时尚无成功保存，0 表示已记录任务，正数为已保存的清单版本。活跃监听在首份快照后、有变化时约每 `checkpoint_interval_ms=30000` 毫秒保存一次，结束时再保存。保存版本滞后时显示最后保存版本。遇到 `storage_error=true` 提示检查磁盘，仍可查看内存结果。
- 默认查询最近样本。用户回看更早数据时，检查 `archive_available` 和 `archive_samples`，在 `snapshot`、`changes` 或 `match` 传 `archive:true`。返回的 `archive` 回显选择。切换范围时清空翻页状态。归档按页从磁盘读取，避免随轮询自动查询。旧版本缺少能力时不传新参数。
- `capabilities.match_same_point=true` 时提供“多次读取同一显示项”。传 `same_point:true` 和 2～50 条读数。每个时间窗含起止两端，任意两个窗口相交都会返回 400 `invalid_history_query`。减小 `window_ms` 或改选时间。不同显示项一起搜索时不传此参数。
- 先展示 `consensus.candidates`，再按需查看独立的 `results[]`。联合项在完整样本中按区、地址、类型、字序、倍率汇总，至少命中两轮，最多 50 项。不要在页面对多轮前 50 名做交集。显示 `matched / consensus.readings`、`distinct_values`、`mean_error`、`mean_offset_ms` 和等值解释。按请求顺序对应 `response_ids`，null 表示该轮未命中。`support_ratio` 是命中比例，不能当作已校准置信度或自动建点依据。

## 3. 列表、任务状态和进度

页面按网关标识和会话编号保存状态。分别维护正在占用名额的任务、用户选中的任务和清单实际所属的任务。比如用户点选上传记录 2，结果会话可能是 1，此时状态栏显示「已复用 #1」。不要把最新一行自动当作当前详情。

| `state` | 页面状态 | 操作及进度 |
| --- | --- | --- |
| `uploading` | 上传中 | `received_bytes / total_bytes`，按服务器确认进度。允许取消 |
| `running` 且 `source=live` | 监听中 | 显示 `elapsed_ms` 和 `duration` 秒。允许停止。达到预计时间后等服务端封存 |
| `running` 且 `source=file` | 解析中 | `processed_bytes / total_bytes`。读到文件末尾仍可能在生成清单，等终态 |
| `stopping` | 正在停止 | 禁用重复操作，继续轮询。以上 4 类活动状态均占用名额 |
| `completed` | 已完成 | 取清单，允许空结果 |
| `partial` | 部分完成 | 展示已有结果及诊断，保留缺失提示 |
| `cancelled` | 已停止或已取消 | 检查 `has_result` 与 `final`。主动停止监听后可能有完整封存结果 |
| `interrupted` | 已中断 | 释放任务名额。`reason=gateway_restart` 时按 `has_result` 查看最后可用版本，标注未封存。未完成上传需重新开始 |
| `failed` | 失败 | 展示 `reason`。有结果时仍可查看最后快照。禁止自动重启任务 |
| `reused` | 已复用 | 读 `result_session` 对应的原会话。若为空或已淘汰，提示重新导入 |

状态、结果和完整性分别判断。普通行的 `has_result` 决定能否取清单，`final` 只表示结果是否已封存。清单里的 `partial` 表示证据不完整，省略时视为假。`reason` 在 `sessions` 中，正常时可为 `null`。工作进程被回收后可能有 `worker_usage.cpu_us` 和 `peak_rss_kib`，缺少字段时显示「—」。

### 建议的前端同步流程

1. 进入页面取能力和最近任务。选中原任务或活动任务，恢复页面只查询，不重新调用创建。网关重启、切换实例或重新登录时清除旧缓存和游标，重新取列表。恢复的版本可能早于浏览器缓存的最后一版。
2. 有活动任务时，建议每轮请求结束后等 500～1000 ms 再查 `sessions`。每个网关只开一个调度器。没有活动任务时降低刷新频率或提供手动刷新。后台标签页暂停或降频，回到前台立即刷新。
3. 新的列表响应整体替换最近任务。对于选中的普通任务，首次 `has_result=true` 或发现 `revision` 增大时请求 `devices`。复用记录先定位原会话。状态和原因每次都更新，失败时版本号可能不变。
4. 文件只在有结果后取一次全量。在线初次传 `after_revision=0`。同一会话只允许一个清单请求在途，返回后按下表合并。应用成功后再保存响应中的 `revision`。若落后列表版本，继续追到已知版本，或直接省略游标取最新全量。
5. 停止或取消后继续刷新，直到终态且最后一版已同步。停止接口只返回指定行，不能用它覆盖整个任务列表。轮询超时可退避重试。创建请求超时时先刷新任务列表，防止重复创建。
6. 页面切换时废弃旧请求回调和定时器。建议用页面代次、网关 ID、会话 ID 三项核对响应归属。离开监听页不会结束服务端任务。上传依赖当前浏览器持有文件，离开前提示上传会中断。

## 4. 增量合并

| `mode` | 处理方式 |
| --- | --- |
| `reset` | 整体替换本地清单和游标。首次、过期、增量太大或终态落后时都可能出现 |
| `delta` | 返回下一版。以 `ip + port` 替换或追加 `devices`，以 `ip` 替换或追加整个 `hosts` 行，包括该主机下的全部服务和读块。未出现的其他主机保留。其余顶层字段用新值覆盖 |
| `unchanged` | 只包含会话元数据。保留清单数组，更新任务状态和封存标记 |

服务器最多保留最近 8 次增量，单版增量正文最多 64 KiB。若发现跨会话、跳版或无本地基础清单，废弃响应，核对当前任务后重新全量同步。增量只用于更新当前视图，不可据此还原每一次 PLC 读取。

**实测示例**　[响应样例](responses.json)中的 `live.reset` 是会话 6 第 1 版，端点已成功读 5 次。`live.unchanged` 不带数组。`live.delta` 第 2 版把计数更新到 10。合并后的结果应与 `live.nextFull` 一致。点击停止后，`live.stopping` 返回一行，随后 `live.cancelled.final=true`。最后再同步 `live.sealed`，第 3 版显示 11 次。

## 5. 文件导入与恢复

- 允许非空 pcap、pcapng，以服务端解析结果为准。小于等于 `max_import_bytes`（1 MiB）可直传。较大文件用分块，上限 `max_file_bytes`（200 MiB）。若需要指定网络标签或复用记录，小文件也可用分块。
- `filename` 为 1～255 个 UTF-8 字节，不能包含路径分隔符，不能为 `.` 或 `..`。`network`、`request_id` 可选，各最多 64 个 UTF-8 字节。三个字段均不能含 ASCII 控制字符。网络标签由用户确认，影响复用范围。
- 每次新上传生成独立的 `request_id`。仅对同一份未修改的文件和同一组元数据重用。重试 `import/start` 后按 `received_bytes` 定位，按 `next_seq` 发送。不要仅凭同名和大小拼接两个文件。无法确认文件一致时取消旧任务、重新上传。
- 每次 `File.slice(offset, offset + max_chunk_bytes)`，按块独立编码标准 Base64，保留填充，去掉换行和 Data URL 前缀。Dashboard 已有 `base64-js`，可用 `fromByteArray(new Uint8Array(await part.arrayBuffer()))`。每块原始数据最多 512 KiB，每次 JSON 请求总大小最多 703148 字节。
- 上一块确认后才发送下一块，禁止并行。最后一块响应丢失时，可重发完全相同的序号和内容。只用后端确认的字节数更新进度。连续 60 秒没有新字节或上传总时长到 30 分钟，服务端自动回收。
- 收齐后调用 `import/finish`，丢失响应可用原上传编号重试。相同网络、长度和文件 SHA-256 命中近期完整成功记录时，返回原结果编号。按 `finish.session` 查结果。重试 `start` 若已收齐则先核对原会话状态，避免重复上传。

## 6. 结果展示

| 显示位置 | 使用字段 | 注意事项 |
| --- | --- | --- |
| 端点列表 | `devices[].ip, port, port_state, protocol, units, matched_reads, exceptions` | 一个 IP 可有多个端口。统计设备主机数用 `hosts.length`，服务端点数用 `devices.length`。端口开放只表示抓包时观察到的通信证据 |
| 层级详情 | `hosts[] → services[] → units[] → clients[] → connections[] → blocks[]` | 摘要里的 `units` 是数字数组，详情里的 `units` 是对象数组。保留站号 0。重连按连接编号区分，源端口在连接层 |
| 协议证据 | `protocol`、`multiple_protocols` | `null` 通常显示「待确认」。若服务标记多协议，显示「多协议」并下钻连接。不能根据 502 端口填协议 |
| 读块范围 | `function, area, start, count` | FC01～04 对应线圈、离散输入、保持寄存器、输入寄存器。零基范围为 `start` 到 `start + count - 1`。不自动加 40001，不把一个寄存器认定为一个业务点位 |
| 统计 | `first_seen, last_seen, matched_reads, exceptions, timing_samples, poll_interval_ms, response_time_ms, exception_codes` | 首末时间为 Unix 毫秒，来自观测源。`published_at` 是清单发布时间。读块时延和周期间隔为近 128 个样本的中位数。用 `??` 保留 0，仅 `null` 显示「—」 |
| 质量 | `partial, diagnostics` | `dropped=null` 表示丢包情况未知。关注 `malformed_frames`、`tcp_gaps`、`source_errors`、`limit_drops`、`evicted_flows`、`evicted_blocks`、`truncated_blocks`。明细可能被裁剪，汇总取服务端值 |

只有读块 `matched_reads > 0` 才有成功读证据。纯异常响应可说明请求范围，不能证明该范围可读。文件 `devices` 响应没有在线会话元数据，状态需从 `sessions` 关联。清单里的 `version` 是结构版本，轮询使用 `revision`。

## 7. 错误处理与前端注意事项

| 现象 | 前端行为 |
| --- | --- |
| 401、403 | 停止自动重试，按现有登录或权限流程处理。仅看独立 Neuron 的 401 无法区分令牌缺失与无管理员权限 |
| 能力接口 404，或返回 HTML | 检查版本、发现编译开关、代理前缀及路由。不要启动轮询 |
| 400 `invalid_duration_or_interface_disabled`、`invalid_session`、`invalid_upload`、`live_session_required` | 核对时长和网卡、会话参数、上传参数以及游标是否错误地传给文件 |
| 404 `unknown_session` | 任务已淘汰、过期、未恢复或编号错误。刷新列表并清空旧游标 |
| 409 `discovery_busy` | 新建冲突时展示活动任务。分块请求冲突时先查进度，保持上传串行 |
| 409 `archive_busy`、`archive_unavailable` | 归档查询占用时稍后重试。归档不可用时刷新会话，保留提示并允许明确切换到最近样本 |
| 400 `archive_window_too_wide` | 缩小时间窗或选定数据区。应用过滤后，相关变化和缺口或读数字样本最多 6000 条。减小页大小无效 |
| 409 `no_result`、`future_revision` | 前者仅在任务运行中继续等待。后者核对当前会话后重新全量同步 |
| 409 `unexpected_seq`、`incomplete_upload` | 取 `sessions` 中的 `received_bytes` 和 `next_seq` 重新定位。跳号响应也含 `next_seq` |
| 409 `upload_conflict`、`upload_closed`、`insufficient_storage` | 分别提示核对文件、核对任务终态、联系管理员检查磁盘。停止盲目重试 |
| 413、500、超时或响应为空 | 区分代理限制、服务错误和离页取消。保留最后清单，标记连接状态。启动和写入先查进度再决定是否重试 |
| HTTP 成功但会话 `failed` | 展示 `reason`。示例有 `unsupported_capture`、`interface_unavailable`、`worker_unavailable`、`worker_stalled`、`worker_cpu_limit`、`timeout` 和 `upload_timeout`。保留未知原因原文便于排障 |

本地 Dashboard 代码中有两项需要前端特别处理。

1. `src/utils/http.ts` 的通用弹窗偏向数字错误码。发现接口使用字符串错误码。可参考 `src/api/config.ts` 的 `_handleErrorSelf` 和 `_handleCustomError`。前者可能让非 2xx 响应走正常返回，取消或断网时也可能返回 `undefined`。需要在 API 层统一检查 HTTP 状态和 `data.error`，同时处理被拦截器拒绝的响应。等待首版和忙碌等分支避免重复弹窗。
2. 当前请求拦截器会执行 `ADD_AXIOS_PROMISE_CANCEL`。`src/store/index.ts` 追加回调，`src/router/index.ts` 在路由切换时清空。500 ms 轮询 8 小时仅查列表就约有 57600 次请求。建议请求完成即释放自身取消回调，或让轮询独立管理取消信号，同时保持原鉴权与代理逻辑。验收时检查待取消队列与在途请求数量，避免随成功请求次数增长。

## 离线校验

在本目录用 TypeScript 和 Node.js 验证增量合并、任务恢复与多轮读数。无需启动网关或连接 PLC。样例来自隔离环境中的模拟设备，基础抓包在 [测试目录](../../tests/fixtures/discovery/)。

```sh
tsc --strict --target ES2019 --module commonjs --outDir build sync.ts
node check.cjs
```

## 联调验收表

| 用例 | 输入或操作 | 期望 |
| --- | --- | --- |
| A01 权限和能力 | 管理员、查看者分别访问。另测未启用发现、未配置网卡 | 查看者不能发起任务或读取结果。区分无权限、版本不支持、仅支持离线。前端隐藏入口不能替代服务端拒绝 |
| A02 基准文件 | 直传 `baseline.pcapng`，或加载 `file` | `127.0.0.1:17502`，Modbus TCP，站号 1，FC03，起点 100、数量 3、成功 1 次。首次轮询间隔显示「—」，响应 0 ms 保留为 0 |
| A03 证据不足 | 直传 `missing-response.pcapng`，或加载 `unconfirmed` | 端口有开放证据，协议待确认，成功读 0 次。页面不猜协议或补地址 |
| A04 在线同步 | 按 `live.reset → live.unchanged → live.delta` 回放，对照 `live.nextFull` | 从 5 次成功读更新为 10 次。清单与全量一致。相同版本无重复行，切换会话后旧响应被丢弃 |
| A05 任务恢复 | 监听期间刷新、切后台、重进页面、另一浏览器启动任务 | 恢复原任务，忙时显示当前占用。旧游标超过保留范围后整表替换。离开页面不会发出停止指令 |
| A06 停止与故障 | 主动停止，或在测试台架使用已有故障用例 | `stopping` 持续刷新到终态。`cancelled + final=true` 可查看封存清单。`failed + has_result=true` 可看最后快照和原因 |
| A07 文件部分成功 | 加载 `partial` 和 `invalid` | 前者保留一组成功读并提示一条坏帧。后者显示格式错误，无结果时不打开空白详情 |
| A08 重传和复用 | 先直传基准文件，再用分块路径发送相同文件，网络标签均为空。另测跳号、重复最后一块和取消 | `reuse.finish` 指向会话 1。上传记录 2 本身没有清单。进度不重复累加，取消后名额释放，复用目标已淘汰时提示重新导入 |
| A09 容量及长时 | 上传 200 MiB 测试文件，拒绝超限文件。监听跨过 60 秒，观察请求数量和页面内存 | 上传按块读取，区分上传与解析。轮询无并发积压、无逐次增长的取消回调，离页后停止。生产目标机 8 小时长测单独记录 |
| A10 地址原始值 | 基准文件的 holding 区每页查两行，再查缺响应文件。在线使用上一版 revision 查询 | 按地址顺序显示 027E、41BC、CCCD，保留前导零。缺响应时无点位。409 revision_changed 时清空分页并同步最新版。未封存结果保留标志 |
| A11 时间核查和读数匹配 | 基准文件选择 1797213794037 ms，匹配 6.38 和 23.6。查看 live.changes | 快照三项原始值与基准一致。首选为 100 的 INT16 × 0.01 和 101 的 FLOAT ABCD。展示次选和误差。在线变化事件数与累计变化数一致。覆盖不完整时提示缺口 |
| A12 保存与中断 | 加载 `persistence.json`，恢复后查 `snapshot_request` | 会话 2 已中断，有快照但未封存，不自动重启。会话 1 合并 6000 条最近样本和 8 条归档样本。遇到归档损坏可切回最近样本 |
| A13 多次读同一个显示项 | 使用 `match_request`，核对 `match.consensus`。再将窗口改为 1 ms | holding 偏移 400，倍率 0.01，命中 2/2 轮。保留 UINT16 说明和响应编号 1、3。窗口交叠时提示调整拍摄间隔或减小窗口 |
