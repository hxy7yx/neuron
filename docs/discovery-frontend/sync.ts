// Dashboard 联调参考。只处理成功响应，不包含登录、HTTP 调用、轮询或 Vue 依赖。
export type State =
  | 'uploading' | 'running' | 'stopping'
  | 'completed' | 'partial' | 'failed' | 'cancelled' | 'reused' | 'interrupted'

export interface Capabilities {
  interface: string | null
  protocols: string[]
  protocol: string
  active_probe: boolean
  default_seconds: number
  max_seconds: number
  max_jobs: number
  max_import_bytes: number
  max_file_bytes: number
  max_chunk_bytes: number
  upload_idle_ms: number
  upload_lifetime_ms: number
  snapshot_interval_ms: number
  snapshot_max_interval_ms: number
  max_delta_bytes: number
  delta_history: number
  long_job_stall_ms: number
  long_job_cpu_percent: number
  max_registers?: number
  max_register_page?: number
  max_history_samples?: number
  history_persistence?: boolean
  max_archive_samples?: number
  checkpoint_interval_ms?: number
  retention_seconds?: number
  match_same_point?: boolean
  max_match_readings?: number
  max_match_candidates?: number
  max_match_window_ms?: number
  max_match_scales?: number
}

interface Meta {
  session: number
  state: State
  revision: number
  final: boolean
  published_at: number
}

type SessionInfo = Meta & {
  restored?: boolean
  saved_revision?: number | null
  storage_error?: boolean
  archive_available?: boolean
  archive_samples?: number
  register_count?: number
  register_dropped_samples?: number
  history_samples?: number
  history_evicted?: number
  reason: string | null
  has_result: boolean
  worker_usage?: { cpu_us: number; peak_rss_kib: number }
}

export type Session = SessionInfo & (
  | { source: 'live'; duration: number; elapsed_ms: number }
  | {
      source: 'file'
      total_bytes: number
      received_bytes: number
      processed_bytes: number
      next_seq?: number
      filename?: string
      network?: string
      result_session?: number | null
    }
)

export interface UploadProgress {
  session: number
  next_seq: number
  received_bytes: number
  max_chunk_bytes: number
}

interface Totals { matched_reads: number; exceptions: number }
interface Timed extends Totals { first_seen: number; last_seen: number }
interface Device extends Totals {
  ip: string
  port: number
  port_state: string
  protocol: string | null
  units: number[]
}
interface Block extends Timed {
  function: number
  area: string
  start: number
  count: number
  timing_samples: number
  poll_interval_ms: number | null
  response_time_ms: number | null
  exception_codes: Record<string, number>
}
interface Connection extends Timed {
  connection: number
  port: number
  protocol: string
  blocks: Block[]
}
interface Client extends Timed { ip: string; connections: Connection[] }
interface Unit extends Timed { unit: number; clients: Client[] }
interface Service extends Timed {
  port: number
  protocol: string | null
  transport: string
  multiple_protocols?: boolean
  units: Unit[]
}
interface Host extends Timed { ip: string; services: Service[] }
interface Inventory {
  version: number
  devices: Device[]
  hosts: Host[]
  diagnostics: Record<string, number | null | undefined>
  vlan_ids: number[]
  partial?: boolean
}

export type FileInventory = Inventory & { source: 'file' }
export type LiveInventory = Inventory & Meta & { source: 'live' }
export type LiveReply =
  | (Meta & { mode: 'unchanged' })
  | (LiveInventory & { mode: 'reset' | 'delta' })
export interface Cursor { session: number; after_revision: number }

export interface RegisterTarget {
  session: number
  device: string
  port: number
  unit: number
  area: 'coil' | 'discrete' | 'holding' | 'input'
}
export type RegisterQuery = RegisterTarget & {
  start?: number
  limit?: number
  revision?: number
  changed_only?: boolean
}
export interface RegisterRow {
  address: number
  raw: string | 0 | 1
  raw_at: number
  first_seen: number
  last_change: number | null
  samples: number
  steps: number
  changes: number
  min: number
  max: number
  evidence: {
    response_id: number
    connection: number
    client: string
    client_port: number
    transaction: number
    function: 1 | 2 | 3 | 4
    start: number
    count: number
    request_at: number
  }
}
export type RegisterPage = RegisterTarget & Meta & {
  now: number
  source: 'file' | 'live'
  partial: boolean
  dropped_samples: number
  total: number
  next: number | null
  changed_only: boolean
  registers: RegisterRow[]
}

type Locator = Omit<RegisterTarget, 'area'>
type Area = RegisterTarget['area']
type Raw = RegisterRow['raw']
type HistoryMeta = Locator & Meta & {
  archive?: boolean
  now: number
  source: 'file' | 'live'
  clock_source: 'capture' | 'gateway'
  area: Area | null
  partial: boolean
  dropped_samples: number
  history_samples: number
  history_evicted: number
  evicted_through: number | null
  history_truncated: boolean
  in_gap: boolean
}
type Page = { total: number; next: number | null }
export type SnapshotQuery = Omit<RegisterQuery, 'changed_only'> & { at: number; archive?: boolean }
export type SnapshotPage = HistoryMeta & Page & {
  area: Area
  at: number
  values: Array<{
    address: number
    raw: Raw
    observed_at: number
    changed_at: number | null
    observed: boolean
    in_gap: boolean
    response_id: number
  }>
}
export type ChangesQuery = Locator & {
  archive?: boolean
  area?: Area
  from: number
  to: number
  limit?: number
} & ({ cursor?: 0; revision?: number } | { cursor: number; revision: number })
export type ChangeEvent = {
  at: number
  prior_at: number
  address: number
  area: Area
  raw: Raw
  response_id: number
} & ({ kind: 'value'; prev: Raw } | { kind: 'gap' })
export type ChangesPage = HistoryMeta & Page & {
  from: number
  to: number
  events: ChangeEvent[]
}
type MatchOptions = { window_ms?: number; tolerance?: number }
export type MatchQuery = Locator & MatchOptions & {
  archive?: boolean
  same_point?: boolean
  area?: 'holding' | 'input'
  revision?: number
  readings: Array<MatchOptions & { id: string; value: string; at: number }>
  scales?: number[]
}
export interface Candidate {
  area: 'holding' | 'input'
  address: number
  type: 'INT16' | 'UINT16' | 'INT32' | 'UINT32' | 'FLOAT'
  also: Array<'UINT16' | 'UINT32'>
  order: 'AB' | 'BA' | 'ABCD' | 'CDAB' | 'BADC' | 'DCBA'
  scale: number
  value: number
  error: number
  at: number
  response_id: number
}
export type JointCandidate = Omit<Candidate, 'value' | 'error' | 'at' | 'response_id'> & {
  matched: number
  distinct_values: number
  support_ratio: number
  mean_error: number
  mean_offset_ms: number
  response_ids: Array<number | null>
}
export type MatchResponse = HistoryMeta & {
  consensus?: { readings: number; truncated: boolean; candidates: JointCandidate[] }
  area: 'holding' | 'input' | null
  results: Array<{
    id: string
    truncated: boolean
    history_truncated: boolean
    in_gap: boolean
    candidates: Candidate[]
  }>
}

export function isActive(row: Session): boolean {
  return ['uploading', 'running', 'stopping'].includes(row.state)
}

// 返回清单所在的会话。reused 行自身没有清单，原会话淘汰后不可跳转。
export function resultSession(row: Session): number | null {
  if (row.source === 'file' && row.state === 'reused') return row.result_session ?? null
  return row.has_result ? row.session : null
}

function upsert<T>(oldRows: T[], changed: T[], key: (item: T) => string): T[] {
  const byKey = new Map<string, T>()
  oldRows.forEach(item => byKey.set(key(item), item))
  changed.forEach(item => byKey.set(key(item), item))
  return Array.from(byKey.values())
}

// 每个网关、每个会话串行请求。调用前由页面丢弃已经切换网关或视图的异步响应。
// 返回 null 表示游标与本地缓存不匹配。保留原展示，重新核对任务后从 0 同步。
export function applyLive(
  current: LiveInventory | undefined, request: Cursor, reply: LiveReply,
): LiveInventory | null {
  const { session, after_revision: after } = request
  if (reply.session !== session || (current && current.session !== session)) return null
  if (after !== (current?.revision ?? 0)) return null
  if (reply.mode === 'unchanged') {
    if (!current || reply.revision !== after) return null
    return { ...current, state: reply.state, final: reply.final, published_at: reply.published_at }
  }
  const { mode, ...inventory } = reply
  if (mode === 'reset') return inventory.revision > after ? inventory : null
  if (mode !== 'delta' || !current || inventory.revision !== after + 1) return null
  // 只对变化的两组数组按键合并。其余顶层字段全部使用本版，不能继承旧 partial。
  return {
    ...inventory,
    devices: upsert(current.devices, inventory.devices, d => d.ip + ':' + d.port),
    hosts: upsert(current.hosts, inventory.hosts, h => h.ip),
  }
}
