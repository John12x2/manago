import type {
  BackupMode,
  FilterState,
  GuestSummary,
  GuestTypeFilter,
  PowerAction,
  RRDTimeframe,
  SortDir,
  SortField,
  StatusFilter,
  ViewMode,
} from './types.ts';

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const;

const GUEST_TYPES: readonly GuestTypeFilter[] = ['all', 'qemu', 'lxc'];
const STATUS_FILTERS: readonly StatusFilter[] = ['all', 'running', 'stopped', 'paused'];
const SORT_FIELDS: readonly SortField[] = ['name', 'vmid', 'cpu', 'ram'];
const SORT_DIRS: readonly SortDir[] = ['asc', 'desc'];
const VIEW_MODES: readonly ViewMode[] = ['cards', 'table'];

function isAllowed<T extends string>(value: string | null, allowlist: readonly T[]): value is T {
  return value !== null && (allowlist as readonly string[]).includes(value);
}

/** Formats a byte count using binary IEC units (B through TiB). */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }

  let value = bytes;
  let unitIndex = 0;

  while (value >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }

  if (unitIndex === 0) {
    return `${Math.round(value)} B`;
  }

  const fixed = value >= 100 ? value.toFixed(0) : value.toFixed(1);
  return `${fixed.replace(/\.0$/, '')} ${BYTE_UNITS[unitIndex]}`;
}

/** Formats a byte-per-second throughput rate using binary IEC units. */
export function formatByteRate(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

/** Formats a 0..1 ratio as a percentage string with one decimal place. */
export function formatPercent(ratio: number): string {
  if (!Number.isFinite(ratio) || ratio <= 0) {
    return '0.0%';
  }
  return `${(ratio * 100).toFixed(1)}%`;
}

/** Formats an uptime duration in seconds, returning an em dash when stopped or zero. */
export function formatUptime(seconds: number, status?: string): string {
  if (status === 'stopped' || !Number.isFinite(seconds) || seconds <= 0) {
    return '—';
  }

  const total = Math.floor(seconds);
  if (total <= 0) {
    return '—';
  }

  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;

  if (days > 0) {
    return `${days}d ${hours}h`;
  }
  if (hours > 0) {
    return `${hours}h ${minutes}m`;
  }
  if (minutes > 0) {
    return `${minutes}m ${secs}s`;
  }
  return `${secs}s`;
}

/** Formats an ISO timestamp as a human-readable relative time string. */
export function formatRelativeTime(iso: string | null, nowMs?: number): string {
  if (!iso) {
    return 'never';
  }

  const thenMs = Date.parse(iso);
  if (Number.isNaN(thenMs)) {
    return 'never';
  }

  const refMs = nowMs ?? Date.now();
  const diffSec = Math.max(0, Math.floor((refMs - thenMs) / 1000));

  if (diffSec < 5) {
    return 'just now';
  }
  if (diffSec < 60) {
    return `${diffSec}s ago`;
  }

  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) {
    return `${diffMin}m ago`;
  }

  const diffHour = Math.floor(diffMin / 60);
  if (diffHour < 24) {
    return `${diffHour}h ago`;
  }

  const diffDay = Math.floor(diffHour / 24);
  return `${diffDay}d ago`;
}

/** Returns a fresh default filter/sort/view state. */
export function defaultFilterState(): FilterState {
  return {
    q: '',
    type: 'all',
    status: 'all',
    tag: '',
    sort: 'vmid',
    dir: 'asc',
    view: 'cards',
  };
}

/** Parses URL query parameters into a validated FilterState with safe defaults. */
export function parseFilterState(search: string): FilterState {
  const defaults = defaultFilterState();
  const params = new URLSearchParams(search);

  const q = params.get('q') ?? defaults.q;
  const rawType = params.get('type');
  const rawStatus = params.get('status');
  const tag = params.get('tag') ?? defaults.tag;
  const rawSort = params.get('sort');
  const rawDir = params.get('dir');
  const rawView = params.get('view');

  return {
    q,
    type: isAllowed(rawType, GUEST_TYPES) ? rawType : defaults.type,
    status: isAllowed(rawStatus, STATUS_FILTERS) ? rawStatus : defaults.status,
    tag,
    sort: isAllowed(rawSort, SORT_FIELDS) ? rawSort : defaults.sort,
    dir: isAllowed(rawDir, SORT_DIRS) ? rawDir : defaults.dir,
    view: isAllowed(rawView, VIEW_MODES) ? rawView : defaults.view,
  };
}

/** Serializes a FilterState into a URL query string, omitting default values. */
export function serializeFilterState(state: FilterState): string {
  const defaults = defaultFilterState();
  const params = new URLSearchParams();

  if (state.q !== defaults.q) {
    params.set('q', state.q);
  }
  if (state.type !== defaults.type) {
    params.set('type', state.type);
  }
  if (state.status !== defaults.status) {
    params.set('status', state.status);
  }
  if (state.tag !== defaults.tag) {
    params.set('tag', state.tag);
  }
  if (state.sort !== defaults.sort) {
    params.set('sort', state.sort);
  }
  if (state.dir !== defaults.dir) {
    params.set('dir', state.dir);
  }
  if (state.view !== defaults.view) {
    params.set('view', state.view);
  }

  const query = params.toString();
  return query ? `?${query}` : '';
}

/** Returns true when any search or filter criterion is active. */
export function hasActiveFilters(state: FilterState): boolean {
  return (
    state.q.trim() !== '' ||
    state.type !== 'all' ||
    state.status !== 'all' ||
    state.tag !== ''
  );
}

/** Collects a deduplicated, sorted list of tags across all guests. */
export function collectTags(guests: GuestSummary[]): string[] {
  const unique = new Set<string>();
  for (const guest of guests) {
    for (const tag of guest.tags) {
      if (tag !== '') {
        unique.add(tag);
      }
    }
  }
  return Array.from(unique).sort(
    (a, b) => a.localeCompare(b, undefined, { sensitivity: 'base' }) || a.localeCompare(b),
  );
}

function ramRatio(guest: GuestSummary): number {
  return guest.max_mem > 0 ? guest.mem / guest.max_mem : 0;
}

/** Filters and sorts guests client-side without mutating the input array. */
export function filterAndSortGuests(guests: GuestSummary[], state: FilterState): GuestSummary[] {
  const needle = state.q.trim().toLowerCase();

  const filtered = guests.filter((guest) => {
    if (state.type !== 'all' && guest.type !== state.type) {
      return false;
    }
    if (state.status !== 'all' && guest.status !== state.status) {
      return false;
    }
    if (state.tag !== '' && !guest.tags.includes(state.tag)) {
      return false;
    }
    if (needle !== '') {
      const matchesName = guest.name.toLowerCase().includes(needle);
      const matchesVmid = String(guest.vmid).includes(needle);
      const matchesNode = guest.node.toLowerCase().includes(needle);
      const matchesTag = guest.tags.some((t) => t.toLowerCase().includes(needle));
      if (!matchesName && !matchesVmid && !matchesNode && !matchesTag) {
        return false;
      }
    }
    return true;
  });

  const dirMultiplier = state.dir === 'desc' ? -1 : 1;

  return filtered.sort((a, b) => {
    let cmp = 0;

    switch (state.sort) {
      case 'name':
        cmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
        break;
      case 'vmid':
        cmp = a.vmid - b.vmid;
        break;
      case 'cpu':
        cmp = a.cpu - b.cpu;
        break;
      case 'ram':
        cmp = ramRatio(a) - ramRatio(b);
        if (cmp === 0) {
          cmp = a.mem - b.mem;
        }
        break;
    }

    const ordered = cmp * dirMultiplier;
    if (ordered !== 0) {
      return ordered;
    }
    return a.vmid - b.vmid;
  });
}

const ACTION_LABELS: Record<PowerAction, string> = {
  start: 'Start',
  shutdown: 'Shutdown',
  reboot: 'Reboot',
  stop: 'Force Stop',
};

const TASK_TYPE_LABELS: Record<string, string> = {
  qmstart: 'Start VM',
  qmshutdown: 'Shutdown VM',
  qmstop: 'Force stop VM',
  qmreboot: 'Reboot VM',
  vzstart: 'Start LXC',
  vzshutdown: 'Shutdown LXC',
  vzstop: 'Force stop LXC',
  vzreboot: 'Reboot LXC',
  vzdump: 'Backup',
  qmsnapshot: 'Create snapshot',
  qmrollback: 'Rollback snapshot',
  qmdelsnapshot: 'Delete snapshot',
  vzsnapshot: 'Create snapshot',
  vzrollback: 'Rollback snapshot',
  vzdelsnapshot: 'Delete snapshot',
};

/** Returns true for any power action that shuts down, reboots, or force-stops a guest. */
export function actionRequiresConfirmation(action: PowerAction): boolean {
  return action !== 'start';
}

/** Formats a power action identifier into a human-readable label. */
export function formatActionLabel(action: PowerAction): string {
  return ACTION_LABELS[action];
}

/** Maps a Proxmox task type identifier to a readable label. */
export function formatTaskType(type: string): string {
  if (Object.hasOwn(TASK_TYPE_LABELS, type)) {
    return TASK_TYPE_LABELS[type];
  }
  return type || 'Task';
}

/** Formats a task duration from Unix start/end timestamps (seconds) into a compact string. */
export function formatTaskDuration(startSec: number, endSec: number, nowSec?: number): string {
  if (!Number.isFinite(startSec) || startSec <= 0) {
    return '—';
  }

  const refEnd =
    Number.isFinite(endSec) && endSec > 0 ? endSec : (nowSec ?? Math.floor(Date.now() / 1000));
  if (!Number.isFinite(refEnd)) {
    return '—';
  }

  const diff = Math.max(0, refEnd - startSec);
  if (diff < 1) {
    return '< 1s';
  }

  const total = Math.floor(diff);
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;

  if (hours > 0) {
    return `${hours}h ${minutes}m`;
  }
  if (minutes > 0) {
    return `${minutes}m ${secs}s`;
  }
  return `${secs}s`;
}

/** Formats a Unix timestamp in seconds using the local locale, returning '—' when unset. */
export function formatUnixTimestamp(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) {
    return '—';
  }
  const date = new Date(sec * 1000);
  if (Number.isNaN(date.getTime())) {
    return '—';
  }
  return date.toLocaleString();
}

const OS_TYPE_LABELS: Record<string, string> = {
  l26: 'Linux 6.x / 2.6+',
  l24: 'Linux 2.4',
  win11: 'Windows 11',
  win10: 'Windows 10',
  win8: 'Windows 8 / 2012',
  win7: 'Windows 7 / 2008 R2',
  wvista: 'Windows Vista / 2008',
  wxp: 'Windows XP',
  w2k8: 'Windows Server 2008',
  w2k3: 'Windows Server 2003',
  w2k: 'Windows 2000',
  solaris: 'Solaris',
  debian: 'Debian',
  ubuntu: 'Ubuntu',
  alpine: 'Alpine Linux',
  archlinux: 'Arch Linux',
  centos: 'CentOS',
  rocky: 'Rocky Linux',
  alma: 'AlmaLinux',
  fedora: 'Fedora',
  opensuse: 'openSUSE',
  gentoo: 'Gentoo',
  nixos: 'NixOS',
  devuan: 'Devuan',
  unmanaged: 'Unmanaged',
  other: 'Other',
};

/** Maps a Proxmox OS type code to a human-readable OS label. */
export function formatOSType(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return '—';
  }
  const key = trimmed.toLowerCase();
  if (Object.hasOwn(OS_TYPE_LABELS, key)) {
    return OS_TYPE_LABELS[key];
  }
  return trimmed;
}

/** Formats a Unix timestamp in seconds as 24-hour HH:MM for RRD chart axes. */
export function formatChartTime(unixSec: number, timeframe: RRDTimeframe): string {
  void timeframe;
  if (!Number.isFinite(unixSec) || unixSec <= 0) {
    return '—';
  }
  const date = new Date(unixSec * 1000);
  if (Number.isNaN(date.getTime())) {
    return '—';
  }
  const hours = String(date.getHours()).padStart(2, '0');
  const minutes = String(date.getMinutes()).padStart(2, '0');
  return `${hours}:${minutes}`;
}

const SNAPSHOT_NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{0,39}$/;

/** Validates a Proxmox snapshot name against the server-side naming rule. */
export function isValidSnapshotName(name: string): boolean {
  if (!SNAPSHOT_NAME_RE.test(name)) {
    return false;
  }
  return name.toLowerCase() !== 'current';
}

/** Extracts the clean archive filename from a Proxmox backup volume ID. */
export function formatBackupVolidName(volid: string): string {
  const trimmed = volid.trim();
  if (!trimmed) {
    return '—';
  }
  const slashIdx = trimmed.lastIndexOf('/');
  if (slashIdx >= 0) {
    const afterSlash = trimmed.slice(slashIdx + 1).trim();
    return afterSlash || '—';
  }
  const colonIdx = trimmed.lastIndexOf(':');
  if (colonIdx >= 0) {
    const afterColon = trimmed.slice(colonIdx + 1).trim();
    return afterColon || '—';
  }
  return trimmed;
}

const BACKUP_MODE_LABELS: Record<BackupMode, string> = {
  snapshot: 'Snapshot',
  suspend: 'Suspend',
  stop: 'Stop',
};

/** Formats a Proxmox backup mode identifier into a human-readable label. */
export function formatBackupModeLabel(mode: BackupMode): string {
  return Object.hasOwn(BACKUP_MODE_LABELS, mode) ? BACKUP_MODE_LABELS[mode] : mode;
}
