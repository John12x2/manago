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

export type GuestStatus = 'running' | 'stopped' | 'paused' | 'unknown';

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
