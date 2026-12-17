<script lang="ts">
  import { untrack } from 'svelte';
  import { createGuestBackup, fetchGuestBackups, fetchTaskStatus } from '../lib/api.ts';
  import {
    formatBackupModeLabel,
    formatBackupVolidName,
    formatBytes,
    formatUnixTimestamp,
  } from '../lib/format.ts';
  import type {
    BackupCompress,
    BackupMode,
    BackupStorageItem,
    GuestBackupsResponse,
    ToastItem,
  } from '../lib/types.ts';

  interface ConfirmRequest {
    title: string;
    description: string;
    targets?: string[];
    confirmLabel: string;
    tone?: 'primary' | 'warn' | 'danger';
    onConfirm: () => void;
  }

  interface ActiveBackupTask {
    node: string;
    upid: string;
    storage: string;
    mode: BackupMode;
    status: 'running' | 'stopped';
    exitStatus: string;
  }

  interface Props {
    node: string;
    type: 'qemu' | 'lxc';
    vmid: number;
    guestName: string;
    isTemplate: boolean;
    readOnly: boolean;
    onRequestConfirm: (req: ConfirmRequest) => void;
    onNotify: (toast: Omit<ToastItem, 'id'>) => void;
    onViewTask: (node: string, upid: string) => void;
  }

  const MODE_OPTIONS: ReadonlyArray<{ value: BackupMode; label: string; hint: string }> = [
    { value: 'snapshot', label: 'Snapshot', hint: 'Live without downtime' },
    { value: 'suspend', label: 'Suspend', hint: 'Briefly pause then resume' },
    { value: 'stop', label: 'Stop', hint: 'Shut down, back up cleanly, then restart' },
  ];

  const COMPRESS_OPTIONS: ReadonlyArray<{ value: BackupCompress; label: string }> = [
    { value: 'zstd', label: 'ZSTD (recommended)' },
    { value: 'gzip', label: 'GZIP' },
    { value: 'lzo', label: 'LZO' },
    { value: '0', label: 'None (uncompressed)' },
  ];

  let {
    node,
    type,
    vmid,
    guestName,
    isTemplate,
    readOnly,
    onRequestConfirm,
    onNotify,
    onViewTask,
  }: Props = $props();

  let data = $state<GuestBackupsResponse | null>(null);
  let loading = $state(true);
  let error = $state('');
  let refreshTick = $state(0);

  let selectedStorage = $state('');
  let mode = $state<BackupMode>('snapshot');
  let compress = $state<BackupCompress>('zstd');
  let submitting = $state(false);
  let actionError = $state('');
  let activeTask = $state<ActiveBackupTask | null>(null);

  let guestIdentityKey = $derived(`${node}:${type}:${vmid}`);
  let guestLabel = $derived(`${guestName} (#${vmid})`);
  let activeTaskRunning = $derived(activeTask !== null && activeTask.status === 'running');
  let mutationsDisabled = $derived(readOnly || isTemplate);

  let activeStorages = $derived(
    (data?.storages ?? []).filter((s) => s.active && s.enabled),
  );
  let sortedBackups = $derived(
    [...(data?.backups ?? [])].sort((a, b) => b.ctime - a.ctime),
  );
  let warnings = $derived(data?.warnings ?? []);
  let selectedModeHint = $derived(
    MODE_OPTIONS.find((opt) => opt.value === mode)?.hint ?? '',
  );
  let formControlDisabled = $derived(
    mutationsDisabled || submitting || activeTaskRunning || activeStorages.length === 0,
  );
  let submitDisabled = $derived(
    mutationsDisabled || !selectedStorage || submitting || activeTaskRunning,
  );

  function formatStorageLabel(s: BackupStorageItem): string {
    if (s.avail > 0) {
      return `${s.storage} (${s.type} · ${formatBytes(s.avail)} free)`;
    }
    return `${s.storage} (${s.type})`;
  }

  function handleRefresh(): void {
    refreshTick += 1;
  }

  async function executeBackup(): Promise<void> {
    if (submitDisabled) {
      return;
    }

    const reqNode = node;
    const reqType = type;
    const reqVmid = vmid;
    const reqKey = guestIdentityKey;
    const reqStorage = selectedStorage;
    const reqMode = mode;
    const reqCompress = compress;

    submitting = true;
    actionError = '';

    try {
      const res = await createGuestBackup(reqNode, reqType, reqVmid, {
        storage: reqStorage,
        mode: reqMode,
        compress: reqCompress,
      });
      if (guestIdentityKey !== reqKey) {
        return;
      }

      const resolvedStorage = res.storage || reqStorage;
      const resolvedMode = res.mode || reqMode;
      activeTask = {
        node: res.node,
        upid: res.upid,
        storage: resolvedStorage,
        mode: resolvedMode,
        status: 'running',
        exitStatus: '',
      };
      onNotify({
        tone: 'ok',
        message: `Backup started on ${resolvedStorage} (${formatBackupModeLabel(resolvedMode)}) for ${guestLabel}`,
        taskNode: res.node,
        taskUpid: res.upid,
      });
    } catch (err) {
      if (guestIdentityKey !== reqKey) {
        return;
      }
      const msg = err instanceof Error ? err.message : 'Failed to start backup';
      actionError = msg;
      onNotify({
        tone: 'err',
        message: `Backup failed to start for ${guestLabel}: ${msg}`,
      });
    } finally {
      if (guestIdentityKey === reqKey) {
        submitting = false;
      }
    }
  }

  function handleBackupSubmit(event: SubmitEvent): void {
    event.preventDefault();
    if (submitDisabled) {
      return;
    }

    if (mode === 'stop') {
      onRequestConfirm({
        title: `Stop and back up ${guestLabel}?`,
        description:
          'Stop mode powers off the guest to create a consistent backup before restarting it.',
        confirmLabel: 'Stop & Back Up',
        tone: 'warn',
        onConfirm: () => {
          void executeBackup();
        },
      });
      return;
    }

    void executeBackup();
  }

  // Reset transient state when switching between guests.
  let previousGuestKey = '';
  $effect(() => {
    if (guestIdentityKey !== previousGuestKey) {
      previousGuestKey = guestIdentityKey;
      data = null;
      error = '';
      selectedStorage = '';
      mode = 'snapshot';
      compress = 'zstd';
      submitting = false;
      actionError = '';
      activeTask = null;
    }
  });

  // Fetch backups and backup-capable storages on mount, guest change, or refresh.
  $effect(() => {
    const reqNode = node;
    const reqType = type;
    const reqVmid = vmid;
    const tick = refreshTick;
    void tick;

    const controller = new AbortController();
    loading = true;
    error = '';

    void fetchGuestBackups(reqNode, reqType, reqVmid, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) {
          return;
        }
        data = res;
        const available = (res.storages ?? []).filter((s) => s.active && s.enabled);
        const currentSelection = untrack(() => selectedStorage);
        if (available.length === 0) {
          selectedStorage = '';
        } else if (!available.some((s) => s.storage === currentSelection)) {
          selectedStorage = available[0].storage;
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          error = err instanceof Error ? err.message : 'Failed to load guest backups';
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          loading = false;
        }
      });

    return () => {
      controller.abort();
    };
  });

  // Poll active backup task every 1500 ms ONLY while activeTask.status === 'running'.
  $effect(() => {
    const currentKey = guestIdentityKey;
    void currentKey;
    const task = activeTask;
    if (!task || task.status !== 'running') {
      return;
    }

    const taskNode = task.node;
    const taskUpid = task.upid;
    const taskStorage = task.storage;
    const taskMode = task.mode;

    const controller = new AbortController();
    let pollTimer: number | null = null;
    let pollInFlight = false;
    let disposed = false;

    const stopPolling = (): void => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    const pollOnce = async (): Promise<void> => {
      if (disposed || pollInFlight || controller.signal.aborted) {
        return;
      }
      pollInFlight = true;
      try {
        const statusItem = await fetchTaskStatus(taskNode, taskUpid, controller.signal);
        if (disposed || controller.signal.aborted) {
          return;
        }
        if (statusItem.status !== 'running') {
          stopPolling();
          refreshTick += 1;
          if (statusItem.exit_status && statusItem.exit_status !== 'OK') {
            activeTask = {
              node: taskNode,
              upid: taskUpid,
              storage: taskStorage,
              mode: taskMode,
              status: 'stopped',
              exitStatus: statusItem.exit_status,
            };
            untrack(() => {
              onNotify({
                tone: 'err',
                message: `Backup on ${taskStorage} failed: ${statusItem.exit_status}`,
                taskNode,
                taskUpid,
              });
            });
          } else {
            activeTask = null;
          }
        }
      } catch (err) {
        if (!disposed && !controller.signal.aborted) {
          stopPolling();
          const msg = err instanceof Error ? err.message : 'Failed to poll backup task status';
          activeTask = {
            node: taskNode,
            upid: taskUpid,
            storage: taskStorage,
            mode: taskMode,
            status: 'stopped',
            exitStatus: msg,
          };
          untrack(() => {
            onNotify({
              tone: 'err',
              message: `Could not confirm backup task status: ${msg}`,
              taskNode,
              taskUpid,
            });
          });
        }
      } finally {
        pollInFlight = false;
      }
    };

    pollTimer = window.setInterval(() => {
      void pollOnce();
    }, 1500);

    return () => {
      disposed = true;
      stopPolling();
      controller.abort();
    };
  });
</script>

<section class="detail-section m5-panel" aria-label="Guest backups">
  {#if warnings.length > 0}
    <div class="m5-warning-banner" role="status">
      <svg class="alert-icon" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
        <path
          fill-rule="evenodd"
          d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495ZM10 5a.75.75 0 0 1 .75.75v3.5a.75.75 0 0 1-1.5 0v-3.5A.75.75 0 0 1 10 5Zm0 9a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z"
          clip-rule="evenodd"
        />
      </svg>
      <div class="m5-warning-content">
        <p class="m5-warning-title">Partial backup storage warning</p>
        <ul class="m5-warning-list">
          {#each warnings as warning, idx (`${idx}-${warning}`)}
            <li>{warning}</li>
          {/each}
        </ul>
      </div>
    </div>
  {/if}

  {#if activeTask}
    <div
      class="m5-task-banner"
      data-state={activeTask.status === 'running' ? 'running' : 'err'}
      role="status"
      aria-live="polite"
    >
      <div class="m5-task-banner-main">
        <span
          class="status-badge"
          data-tone={activeTask.status === 'running' ? 'warn' : 'err'}
        >
          <span>{activeTask.status === 'running' ? 'Running' : 'Failed'}</span>
        </span>
        <div class="m5-task-banner-text">
          <p class="m5-task-banner-title">
            Backup to <span class="mono-val">{activeTask.storage}</span> ({formatBackupModeLabel(activeTask.mode)})
          </p>
          {#if activeTask.status !== 'running' && activeTask.exitStatus}
            <p class="m5-task-banner-sub">{activeTask.exitStatus}</p>
          {:else}
            <p class="m5-task-banner-sub">Waiting for vzdump task completion...</p>
          {/if}
        </div>
      </div>
      <div class="m5-task-banner-actions">
        <button
          type="button"
          class="btn-secondary"
          onclick={() => onViewTask(activeTask!.node, activeTask!.upid)}
        >
          View log
        </button>
        {#if activeTask.status !== 'running'}
          <button
            type="button"
            class="btn-ghost"
            onclick={() => {
              activeTask = null;
            }}
          >
            Dismiss
          </button>
        {/if}
      </div>
    </div>
  {/if}

  <article class="detail-card m5-form-card">
    <div class="detail-card-head">
      <h3 class="detail-card-title">Back up now</h3>
      {#if isTemplate}
        <span class="template-badge">Template</span>
      {:else if readOnly}
        <span class="badge badge-readonly">Read-only</span>
      {/if}
    </div>

    {#if mutationsDisabled}
      <p class="m5-muted-notice" role="note">
        {#if isTemplate}
          Templates cannot be backed up from this panel.
        {:else}
          Read-only mode is active. Starting a backup is disabled.
        {/if}
      </p>
    {:else if !loading && data && activeStorages.length === 0}
      <p class="m5-muted-notice" role="note">
        No active, enabled backup storages are available on node {node}.
      </p>
    {/if}

    {#if actionError}
      <div class="drawer-inline-error" role="alert">
        <p>{actionError}</p>
      </div>
    {/if}

    <form class="m5-form" onsubmit={handleBackupSubmit}>
      <div class="m5-backup-grid">
        <div class="m5-field">
          <label class="m5-label" for="backup-storage-select">Target storage</label>
          <select
            id="backup-storage-select"
            class="control-select m5-select"
            disabled={formControlDisabled}
            bind:value={selectedStorage}
          >
            {#if activeStorages.length === 0}
              <option value="">No backup storage available</option>
            {:else}
              {#each activeStorages as storage (storage.storage)}
                <option value={storage.storage}>{formatStorageLabel(storage)}</option>
              {/each}
            {/if}
          </select>
        </div>

        <div class="m5-field">
          <label class="m5-label" for="backup-compress-select">Compression</label>
          <select
            id="backup-compress-select"
            class="control-select m5-select"
            disabled={formControlDisabled}
            bind:value={compress}
          >
            {#each COMPRESS_OPTIONS as opt (opt.value)}
              <option value={opt.value}>{opt.label}</option>
            {/each}
          </select>
        </div>

        <div class="m5-field m5-field-mode">
          <span id="backup-mode-label" class="m5-label">Backup mode</span>
          <div class="segmented" role="group" aria-labelledby="backup-mode-label">
            {#each MODE_OPTIONS as opt (opt.value)}
              <button
                type="button"
                class="seg-btn"
                aria-pressed={mode === opt.value}
                disabled={formControlDisabled}
                onclick={() => {
                  mode = opt.value;
                }}
              >
                {opt.label}
              </button>
            {/each}
          </div>
          <p class="m5-field-hint">{selectedModeHint}</p>
        </div>
      </div>

      <div class="m5-form-footer">
        <span class="m5-spacer" aria-hidden="true"></span>
        <button type="submit" class="btn-primary" disabled={submitDisabled}>
          {submitting ? 'Starting...' : 'Back up now'}
        </button>
      </div>
    </form>
  </article>

  <article class="detail-card m5-list-card">
    <div class="m5-list-header">
      <div class="m5-list-title-group">
        <h3 class="detail-card-title">Existing backups</h3>
        {#if data}
          <span class="drawer-count">{sortedBackups.length}</span>
        {/if}
      </div>
      <button type="button" class="btn-secondary" onclick={handleRefresh} disabled={loading}>
        <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
          <path
            fill-rule="evenodd"
            d="M15.312 11.424a5.5 5.5 0 0 1-9.201 2.466l-.312-.311h2.433a.75.75 0 0 0 0-1.5H3.989a.75.75 0 0 0-.75.75v4.242a.75.75 0 0 0 1.5 0v-2.43l.31.31a7 7 0 0 0 11.712-3.138.75.75 0 0 0-1.449-.39Zm1.23-3.723a.75.75 0 0 0 .219-.53V2.929a.75.75 0 0 0-1.5 0V5.36l-.31-.31A7 7 0 0 0 3.239 8.188a.75.75 0 1 0 1.448.389A5.5 5.5 0 0 1 13.89 6.11l.311.31h-2.432a.75.75 0 0 0 0 1.5h4.243a.75.75 0 0 0 .53-.219Z"
            clip-rule="evenodd"
          />
        </svg>
        <span>Refresh</span>
      </button>
    </div>

    {#if loading && !data}
      <div class="task-skeleton-list" aria-busy="true">
        <span class="sr-only">Loading backups...</span>
        {#each [0, 1, 2] as idx (idx)}
          <div class="task-skeleton-row" aria-hidden="true">
            <div class="skeleton skeleton-title"></div>
            <div class="skeleton skeleton-line"></div>
            <div class="skeleton skeleton-sub"></div>
          </div>
        {/each}
      </div>
    {:else if error && !data}
      <div class="detail-error-card" role="alert">
        <div>
          <h3>Unable to load backups</h3>
          <p>{error}</p>
        </div>
        <button type="button" class="btn-primary" onclick={handleRefresh}>
          Retry
        </button>
      </div>
    {:else if sortedBackups.length === 0}
      <div class="empty-state m5-empty">
        <h2>No backups found</h2>
        <p>No existing backup archives were found for #{vmid} across available storages.</p>
      </div>
    {:else}
      {#if error}
        <div class="drawer-inline-error" role="alert">
          <p>{error}</p>
          <button type="button" class="btn-secondary" onclick={handleRefresh}>
            Retry
          </button>
        </div>
      {/if}

      <ul class="m5-backup-list">
        {#each sortedBackups as backup (backup.volid)}
          <li class="m5-backup-row">
            <div class="m5-backup-main">
              <div class="m5-backup-title-row">
                <span class="m5-backup-name">{formatBackupVolidName(backup.volid)}</span>
                {#if backup.protected}
                  <span class="status-badge" data-tone="accent">
                    <span>Protected</span>
                  </span>
                {/if}
              </div>

              <div class="m5-backup-badges">
                <span class="spec-item-badge">{backup.storage}</span>
                {#if backup.format}
                  <span class="spec-item-badge">{backup.format}</span>
                {/if}
                <span class="m5-backup-stat">{formatBytes(backup.size)}</span>
                <span class="m5-backup-stat">{formatUnixTimestamp(backup.ctime)}</span>
              </div>

              {#if backup.notes.trim() !== ''}
                <p class="m5-backup-notes">{backup.notes.trim()}</p>
              {/if}
            </div>
          </li>
        {/each}
      </ul>
    {/if}
  </article>
</section>
