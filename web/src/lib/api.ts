import type {
  AuthSession,
  BackupTaskResponse,
  BulkPowerResponse,
  BulkPowerTarget,
  ConnectionTestResult,
  CreateBackupRequest,
  CreateSnapshotRequest,
  GuestBackupsResponse,
  GuestDetailResponse,
  GuestRRDResponse,
  PowerAction,
  PowerActionResponse,
  RRDTimeframe,
  SettingsInfo,
  SnapshotItem,
  SnapshotsListResponse,
  SnapshotTaskResponse,
  TaskItem,
  TaskLogEntry,
  TaskLogResponse,
  TasksListResponse,
} from './types.ts';

let csrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

/** Stores the active CSRF token in module memory only (never browser storage). */
export function setCsrfToken(token: string | null): void {
  csrfToken = token && token.trim() !== '' ? token : null;
}

/** Registers a callback invoked when an authenticated API request returns 401. */
export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

/** Error returned when a LabDeck API request responds with a non-2xx status. */
export class ApiError extends Error {
  readonly status: number;
  readonly retryAfter?: number;

  constructor(status: number, message: string, retryAfter?: number) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    if (retryAfter !== undefined) {
      this.retryAfter = retryAfter;
    }
  }
}

function parseRetryAfterHeader(res: Response): number | undefined {
  if (res.status !== 429) {
    return undefined;
  }
  const raw = res.headers.get('Retry-After');
  if (!raw) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return undefined;
  }
  const seconds = Number.parseInt(trimmed, 10);
  return Number.isSafeInteger(seconds) && seconds > 0 ? seconds : undefined;
}

/** Safely extracts an API error message from a JSON response, falling back to HTTP status. */
export async function parseErrorMessage(res: Response): Promise<string> {
  try {
    const data: unknown = await res.json();
    if (
      typeof data === 'object' &&
      data !== null &&
      'error' in data &&
      typeof (data as { error: unknown }).error === 'string' &&
      (data as { error: string }).error.trim() !== ''
    ) {
      return (data as { error: string }).error;
    }
  } catch {
    // Ignore non-JSON or empty error bodies and fall back to status text.
  }
  return `Request failed (HTTP ${res.status})`;
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const method = (init?.method ?? 'GET').toUpperCase();
  const headers = new Headers(init?.headers);
  const isSafeMethod = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
  if (!isSafeMethod && url !== '/api/auth/login' && csrfToken) {
    headers.set('X-CSRF-Token', csrfToken);
  }

  const res = await fetch(url, {
    ...init,
    headers,
    credentials: 'same-origin',
  });
  if (!res.ok) {
    const retryAfter = parseRetryAfterHeader(res);
    const message = await parseErrorMessage(res);
    if (res.status === 401 && url !== '/api/auth/login' && url !== '/api/auth/me') {
      unauthorizedHandler?.();
    }
    throw new ApiError(res.status, message, retryAfter);
  }
  return (await res.json()) as T;
}

/** Verifies the current cookie session and returns user metadata and a CSRF token. */
export async function fetchAuthMe(signal?: AbortSignal): Promise<AuthSession> {
  const session = await requestJson<AuthSession>('/api/auth/me', { signal });
  setCsrfToken(session.csrf_token);
  return session;
}

/** Authenticates with username and password and stores the returned CSRF token in memory. */
export async function login(username: string, password: string): Promise<AuthSession> {
  const session = await requestJson<AuthSession>('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  setCsrfToken(session.csrf_token);
  return session;
}

/** Ends the current session and always clears the in-memory CSRF token. */
export async function logout(): Promise<void> {
  try {
    await requestJson<{ status: string }>('/api/auth/logout', { method: 'POST' });
  } finally {
    setCsrfToken(null);
  }
}

/** Fetches sanitized server configuration and session policy for the Settings view. */
export async function fetchSettings(signal?: AbortSignal): Promise<SettingsInfo> {
  return requestJson<SettingsInfo>('/api/settings', { signal });
}

/** Runs a live Proxmox VE connectivity and permissions diagnostic from the backend. */
export async function testProxmoxConnection(): Promise<ConnectionTestResult> {
  return requestJson<ConnectionTestResult>('/api/settings/test-connection', {
    method: 'POST',
  });
}

/** Triggers a power action on a single QEMU VM or LXC container. */
export async function triggerPowerAction(
  node: string,
  type: string,
  vmid: number,
  action: PowerAction,
): Promise<PowerActionResponse> {
  const url = `/api/nodes/${encodeURIComponent(node)}/${encodeURIComponent(type)}/${vmid}/power`;
  return requestJson<PowerActionResponse>(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action }),
  });
}

/** Triggers a power action across multiple QEMU/LXC targets. */
export async function triggerBulkPower(
  action: PowerAction,
  targets: BulkPowerTarget[],
): Promise<BulkPowerResponse> {
  return requestJson<BulkPowerResponse>('/api/bulk/power', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action, targets }),
  });
}

/** Fetches recent cluster tasks from the backend, optionally filtered by node and/or VMID. */
export async function fetchTasks(
  signal?: AbortSignal,
  filter?: { node?: string; vmid?: number },
): Promise<TaskItem[]> {
  const params = new URLSearchParams();
  if (filter?.node) {
    params.set('node', filter.node);
  }
  if (filter?.vmid !== undefined && Number.isInteger(filter.vmid)) {
    params.set('vmid', String(filter.vmid));
  }
  const query = params.toString();
  const url = `/api/tasks${query ? `?${query}` : ''}`;
  const data = await requestJson<TasksListResponse>(url, { signal });
  return data.tasks ?? [];
}

/** Fetches detailed configuration, status, and network interfaces for a single guest. */
export async function fetchGuestDetail(
  node: string,
  type: string,
  vmid: number,
  signal?: AbortSignal,
): Promise<GuestDetailResponse> {
  const url = `/api/nodes/${encodeURIComponent(node)}/${encodeURIComponent(type)}/${vmid}/detail`;
  return requestJson<GuestDetailResponse>(url, { signal });
}

/** Fetches RRD performance metrics for a single guest over the requested timeframe. */
export async function fetchGuestRRD(
  node: string,
  type: string,
  vmid: number,
  timeframe: RRDTimeframe,
  signal?: AbortSignal,
): Promise<GuestRRDResponse> {
  const url = `/api/nodes/${encodeURIComponent(node)}/${encodeURIComponent(type)}/${vmid}/rrddata?timeframe=${encodeURIComponent(timeframe)}`;
  return requestJson<GuestRRDResponse>(url, { signal });
}

/** Fetches the current status of a specific node task by UPID. */
export async function fetchTaskStatus(
  node: string,
  upid: string,
  signal?: AbortSignal,
): Promise<TaskItem> {
  const url = `/api/nodes/${encodeURIComponent(node)}/tasks/${encodeURIComponent(upid)}/status`;
  return requestJson<TaskItem>(url, { signal });
}

/** Fetches paginated log lines for a specific node task by UPID. */
export async function fetchTaskLog(
  node: string,
  upid: string,
  start?: number,
  limit?: number,
  signal?: AbortSignal,
): Promise<TaskLogEntry[]> {
  const params = new URLSearchParams();
  if (start !== undefined) {
    params.set('start', String(start));
  }
  if (limit !== undefined) {
    params.set('limit', String(limit));
  }
  const query = params.toString();
  const url = `/api/nodes/${encodeURIComponent(node)}/tasks/${encodeURIComponent(upid)}/log${
    query ? `?${query}` : ''
  }`;
  const data = await requestJson<TaskLogResponse>(url, { signal });
  return data.lines ?? [];
}

function guestBasePath(node: string, type: string, vmid: number): string {
  return `/api/nodes/${encodeURIComponent(node)}/${encodeURIComponent(type)}/${vmid}`;
}

/** Fetches the list of snapshots for a QEMU VM or LXC container. */
export async function fetchSnapshots(
  node: string,
  type: string,
  vmid: number,
  signal?: AbortSignal,
): Promise<SnapshotItem[]> {
  const url = `${guestBasePath(node, type, vmid)}/snapshots`;
  const data = await requestJson<SnapshotsListResponse>(url, { signal });
  return data.snapshots ?? [];
}

/** Creates a new snapshot on a QEMU VM or LXC container. */
export async function createSnapshot(
  node: string,
  type: string,
  vmid: number,
  body: CreateSnapshotRequest,
): Promise<SnapshotTaskResponse> {
  const url = `${guestBasePath(node, type, vmid)}/snapshots`;
  return requestJson<SnapshotTaskResponse>(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** Rolls back a QEMU VM or LXC container to the named snapshot. */
export async function rollbackSnapshot(
  node: string,
  type: string,
  vmid: number,
  snapname: string,
): Promise<SnapshotTaskResponse> {
  const url = `${guestBasePath(node, type, vmid)}/snapshots/${encodeURIComponent(snapname)}/rollback`;
  return requestJson<SnapshotTaskResponse>(url, { method: 'POST' });
}

/** Deletes the named snapshot from a QEMU VM or LXC container. */
export async function deleteSnapshot(
  node: string,
  type: string,
  vmid: number,
  snapname: string,
): Promise<SnapshotTaskResponse> {
  const url = `${guestBasePath(node, type, vmid)}/snapshots/${encodeURIComponent(snapname)}`;
  return requestJson<SnapshotTaskResponse>(url, { method: 'DELETE' });
}

/** Fetches backup-capable storages and existing backup archives for a guest. */
export async function fetchGuestBackups(
  node: string,
  type: string,
  vmid: number,
  signal?: AbortSignal,
): Promise<GuestBackupsResponse> {
  const url = `${guestBasePath(node, type, vmid)}/backups`;
  return requestJson<GuestBackupsResponse>(url, { signal });
}

/** Starts a vzdump backup task for a QEMU VM or LXC container. */
export async function createGuestBackup(
  node: string,
  type: string,
  vmid: number,
  body: CreateBackupRequest,
): Promise<BackupTaskResponse> {
  const url = `${guestBasePath(node, type, vmid)}/backups`;
  return requestJson<BackupTaskResponse>(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}
