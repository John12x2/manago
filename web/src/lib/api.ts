import type {
  BackupTaskResponse,
  BulkPowerResponse,
  BulkPowerTarget,
  CreateBackupRequest,
  CreateSnapshotRequest,
  GuestBackupsResponse,
  GuestDetailResponse,
  GuestRRDResponse,
  PowerAction,
  PowerActionResponse,
  RRDTimeframe,
  SnapshotItem,
  SnapshotsListResponse,
  SnapshotTaskResponse,
  TaskItem,
  TaskLogEntry,
  TaskLogResponse,
  TasksListResponse,
} from './types.ts';

/** Error returned when a LabDeck API request responds with a non-2xx status. */
export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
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
  const res = await fetch(url, init);
  if (!res.ok) {
    throw new ApiError(res.status, await parseErrorMessage(res));
  }
  return (await res.json()) as T;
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
