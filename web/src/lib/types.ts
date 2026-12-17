export interface NodeSummary {
  node: string;
  status: string;
  cpu: number;
  max_cpu: number;
  mem: number;
  max_mem: number;
  disk: number;
  max_disk: number;
  uptime: number;
}

export type GuestStatus = 'running' | 'stopped' | 'paused' | 'unknown' | 'starting' | 'stopping';

export interface GuestSummary {
  id: string;
  vmid: number;
  node: string;
  type: 'qemu' | 'lxc' | string;
  name: string;
  status: GuestStatus;
  cpu: number;
  max_cpu: number;
  mem: number;
  max_mem: number;
  disk: number;
  max_disk: number;
  uptime: number;
  tags: string[];
  template: boolean;
  lock: string;
}

export interface Snapshot {
  nodes: NodeSummary[];
  guests: GuestSummary[];
  connected: boolean;
  configured: boolean;
  read_only: boolean;
  poll_interval_seconds: number;
  last_updated: string | null;
  error: string;
  proxmox_url?: string;
}

export type SortField = 'name' | 'vmid' | 'cpu' | 'ram';
export type SortDir = 'asc' | 'desc';
export type ViewMode = 'cards' | 'table';
export type GuestTypeFilter = 'all' | 'qemu' | 'lxc';
export type StatusFilter = 'all' | 'running' | 'stopped' | 'paused';

export interface FilterState {
  q: string;
  type: GuestTypeFilter;
  status: StatusFilter;
  tag: string;
  sort: SortField;
  dir: SortDir;
  view: ViewMode;
}

export type ThemeMode = 'system' | 'light' | 'dark';
export type StreamState = 'connecting' | 'live' | 'reconnecting';

export type PowerAction = 'start' | 'shutdown' | 'stop' | 'reboot';

export interface PowerActionResponse {
  upid: string;
  node: string;
  type: string;
  vmid: number;
  action: PowerAction;
}

export interface BulkPowerTarget {
  node: string;
  type: string;
  vmid: number;
}

export interface BulkPowerResultItem {
  node: string;
  type: string;
  vmid: number;
  ok: boolean;
  upid?: string;
  error?: string;
}

export interface BulkPowerResponse {
  action: PowerAction;
  results: BulkPowerResultItem[];
}

export interface TaskItem {
  upid: string;
  node: string;
  type: string;
  id: string;
  user: string;
  status: 'running' | 'stopped' | string;
  exit_status: string;
  start_time: number;
  end_time: number;
}

export interface TasksListResponse {
  tasks: TaskItem[];
}

export interface TaskLogEntry {
  n: number;
  t: string;
}

export interface TaskLogResponse {
  lines: TaskLogEntry[];
}

export interface ToastItem {
  id: string;
  tone: 'ok' | 'err' | 'info';
  message: string;
  taskNode?: string;
  taskUpid?: string;
}

export type RRDTimeframe = 'hour' | 'day';
export type GuestDetailTab = 'overview' | 'snapshots' | 'backups' | 'tasks';
export type IPStatus =
  | 'ok'
  | 'stopped'
  | 'agent_unavailable'
  | 'permission_denied'
  | 'dhcp_stopped'
  | 'unavailable';

export interface GuestDiskSpec {
  id: string;
  spec: string;
  storage: string;
  size: string;
  mount_point: string;
  raw: string;
}

export interface GuestNICSpec {
  id: string;
  name: string;
  bridge: string;
  model: string;
  mac: string;
  ip: string;
  ip6: string;
  vlan: number;
  firewall: boolean;
  raw: string;
}

export interface GuestConfigSummary {
  name: string;
  cores: number;
  sockets: number;
  cpu_type: string;
  memory_mb: number;
  swap_mb: number;
  balloon_mb: number;
  os_type: string;
  arch: string;
  bios: string;
  machine: string;
  boot_order: string;
  on_boot: boolean;
  agent_enabled: boolean;
  unprivileged: boolean;
  features: string[];
  description: string;
  tags: string[];
  template: boolean;
  disks: GuestDiskSpec[];
  nics: GuestNICSpec[];
}

export interface GuestIPAddress {
  address: string;
  family: 'ipv4' | 'ipv6' | string;
  prefix: number;
  link_local: boolean;
}

export interface GuestNetworkInterface {
  name: string;
  mac: string;
  ips: GuestIPAddress[];
}

export interface GuestStatusDetail {
  vmid: number;
  name: string;
  status: GuestStatus;
  cpu: number;
  cpus: number;
  mem: number;
  max_mem: number;
  disk: number;
  max_disk: number;
  uptime: number;
  pid: number;
  lock: string;
  tags: string[];
  template: boolean;
  agent: boolean;
  net_in: number;
  net_out: number;
}

export interface GuestDetailResponse {
  node: string;
  type: 'qemu' | 'lxc' | string;
  vmid: number;
  status: GuestStatusDetail;
  config: GuestConfigSummary;
  interfaces: GuestNetworkInterface[];
  ip_status: IPStatus;
  ip_hint: string;
  proxmox_url?: string;
}

export interface RRDPoint {
  time: number;
  cpu: number | null;
  maxcpu: number | null;
  mem: number | null;
  maxmem: number | null;
  netin: number | null;
  netout: number | null;
  diskread: number | null;
  diskwrite: number | null;
}

export interface GuestRRDResponse {
  timeframe: RRDTimeframe;
  points: RRDPoint[];
}

export interface SnapshotItem {
  name: string;
  description: string;
  parent: string;
  snaptime: number;
  vmstate: boolean;
  current: boolean;
}

export interface SnapshotsListResponse {
  snapshots: SnapshotItem[];
}

export interface CreateSnapshotRequest {
  name: string;
  description?: string;
  vmstate?: boolean;
}

export interface SnapshotTaskResponse {
  upid: string;
  node: string;
  type: string;
  vmid: number;
  action: 'snapshot_create' | 'snapshot_rollback' | 'snapshot_delete' | string;
  snapshot: string;
}

export type BackupMode = 'snapshot' | 'suspend' | 'stop';
export type BackupCompress = 'zstd' | 'gzip' | 'lzo' | '0';

export interface BackupStorageItem {
  storage: string;
  type: string;
  avail: number;
  used: number;
  total: number;
  active: boolean;
  enabled: boolean;
}

export interface BackupArchiveItem {
  volid: string;
  storage: string;
  format: string;
  size: number;
  ctime: number;
  vmid: number;
  notes: string;
  protected: boolean;
}

export interface GuestBackupsResponse {
  storages: BackupStorageItem[];
  backups: BackupArchiveItem[];
  warnings: string[];
}

export interface CreateBackupRequest {
  storage: string;
  mode: BackupMode;
  compress?: BackupCompress;
}

export interface BackupTaskResponse {
  upid: string;
  node: string;
  type: string;
  vmid: number;
  storage: string;
  mode: BackupMode;
  compress: BackupCompress;
}

export interface AuthSession {
  username: string;
  csrf_token: string;
  read_only: boolean;
  expires_at: string;
}

export type TLSMode = 'fingerprint' | 'ca_bundle' | 'system_ca' | 'insecure_skip_verify';

export interface SettingsInfo {
  proxmox_url: string;
  token_id: string;
  token_configured: boolean;
  read_only: boolean;
  poll_interval_seconds: number;
  tls_mode: TLSMode;
  tls_insecure_skip_verify: boolean;
  tls_fingerprint_set: boolean;
  tls_ca_cert_set: boolean;
  version: string;
  auth_username: string;
  session_idle_timeout: string;
  session_max_lifetime: string;
}

export type ConnectionTestErrorCode =
  | 'unconfigured'
  | 'unreachable'
  | 'tls_error'
  | 'bad_token'
  | 'insufficient_permission'
  | 'upstream_error';

export interface ConnectionTestResult {
  ok: boolean;
  latency_ms: number;
  proxmox_version?: string;
  proxmox_release?: string;
  node_count?: number;
  guest_count?: number;
  error_code?: ConnectionTestErrorCode;
  message?: string;
  hint?: string;
}
