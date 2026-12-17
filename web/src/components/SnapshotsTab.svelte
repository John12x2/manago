<script lang="ts">
  import { untrack } from 'svelte';
  import {
    createSnapshot,
    deleteSnapshot,
    fetchSnapshots,
    fetchTaskStatus,
    rollbackSnapshot,
  } from '../lib/api.ts';
  import { formatUnixTimestamp, isValidSnapshotName } from '../lib/format.ts';
  import type { GuestStatus, SnapshotItem, ToastItem } from '../lib/types.ts';

  interface ConfirmRequest {
    title: string;
    description: string;
    targets?: string[];
    confirmLabel: string;
    tone?: 'primary' | 'warn' | 'danger';
    onConfirm: () => void;
  }

  interface ActiveSnapshotTask {
    node: string;
    upid: string;
    action: string;
    snapshot: string;
    status: 'running' | 'stopped';
    exitStatus: string;
  }

  interface Props {
    node: string;
    type: 'qemu' | 'lxc';
    vmid: number;
    guestName: string;
    guestStatus: GuestStatus;
    isTemplate: boolean;
    readOnly: boolean;
    onRequestConfirm: (req: ConfirmRequest) => void;
    onNotify: (toast: Omit<ToastItem, 'id'>) => void;
    onViewTask: (node: string, upid: string) => void;
  }

  let {
    node,
    type,
    vmid,
    guestName,
    guestStatus,
    isTemplate,
    readOnly,
    onRequestConfirm,
    onNotify,
    onViewTask,
  }: Props = $props();

  let snapshots = $state<SnapshotItem[]>([]);
  let loading = $state(true);
  let error = $state('');
  let refreshTick = $state(0);

  let name = $state('');
  let nameDirty = $state(false);
  let description = $state('');
  let vmstate = $state(false);
  let submitting = $state(false);
  let actionError = $state('');
  let activeTask = $state<ActiveSnapshotTask | null>(null);

  let guestIdentityKey = $derived(`${node}:${type}:${vmid}`);
  let guestLabel = $derived(`${guestName} (#${vmid})`);
  let canIncludeVmstate = $derived(type === 'qemu' && guestStatus === 'running');
  let activeTaskRunning = $derived(activeTask !== null && activeTask.status === 'running');
  let mutationsDisabled = $derived(readOnly || isTemplate);
  let nameValid = $derived(isValidSnapshotName(name));
  let showNameError = $derived((nameDirty || name.length > 0) && name.length > 0 && !nameValid);
  let submitDisabled = $derived(
    mutationsDisabled || !nameValid || submitting || activeTaskRunning,
  );
  let rowActionDisabled = $derived(mutationsDisabled || submitting || activeTaskRunning);

  let savedSnapshotsCount = $derived(snapshots.filter((s) => !s.current).length);

  function nameValidationMessage(value: string): string {
    if (value.toLowerCase() === 'current') {
      return '"current" is reserved by Proxmox and cannot be used as a snapshot name.';
    }
    return 'Start with an ASCII letter (A–Z, a–z), then use letters, digits, underscores (_), or hyphens (-), up to 40 characters.';
  }

  function taskActionLabel(action: string): string {
    switch (action) {
      case 'snapshot_create':
        return 'Creating snapshot';
      case 'snapshot_rollback':
        return 'Rolling back to snapshot';
      case 'snapshot_delete':
        return 'Deleting snapshot';
      default:
        return 'Snapshot task';
    }
  }

  function handleRefresh(): void {
    refreshTick += 1;
  }

  function handleNameInput(): void {
    nameDirty = true;
    actionError = '';
  }

  async function handleCreateSubmit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    nameDirty = true;
    if (submitDisabled) {
      return;
    }

    const reqNode = node;
    const reqType = type;
    const reqVmid = vmid;
    const reqKey = guestIdentityKey;
    const snapName = name;
    const desc = description.trim();
    const includeRam = canIncludeVmstate && vmstate;

    submitting = true;
    actionError = '';

    try {
      const res = await createSnapshot(reqNode, reqType, reqVmid, {
        name: snapName,
        ...(desc ? { description: desc } : {}),
        ...(includeRam ? { vmstate: true } : {}),
      });
      if (guestIdentityKey !== reqKey) {
        return;
      }

      const resolvedSnap = res.snapshot || snapName;
      name = '';
      nameDirty = false;
      description = '';
      vmstate = false;
      activeTask = {
        node: res.node,
        upid: res.upid,
        action: res.action || 'snapshot_create',
        snapshot: resolvedSnap,
        status: 'running',
        exitStatus: '',
      };
      onNotify({
        tone: 'ok',
        message: `Snapshot "${resolvedSnap}" creation started for ${guestLabel}`,
        taskNode: res.node,
        taskUpid: res.upid,
      });
    } catch (err) {
      if (guestIdentityKey !== reqKey) {
        return;
      }
      const msg = err instanceof Error ? err.message : 'Failed to create snapshot';
      actionError = msg;
      onNotify({
        tone: 'err',
        message: `Create snapshot failed for ${guestLabel}: ${msg}`,
      });
    } finally {
      if (guestIdentityKey === reqKey) {
        submitting = false;
      }
    }
  }

  async function executeRollback(snapName: string): Promise<void> {
    if (rowActionDisabled) {
      return;
    }
    const reqNode = node;
    const reqType = type;
    const reqVmid = vmid;
    const reqKey = guestIdentityKey;

    submitting = true;
    actionError = '';

    try {
      const res = await rollbackSnapshot(reqNode, reqType, reqVmid, snapName);
      if (guestIdentityKey !== reqKey) {
        return;
      }
      const resolvedSnap = res.snapshot || snapName;
      activeTask = {
        node: res.node,
        upid: res.upid,
        action: res.action || 'snapshot_rollback',
        snapshot: resolvedSnap,
        status: 'running',
        exitStatus: '',
      };
      onNotify({
        tone: 'ok',
        message: `Rollback to "${resolvedSnap}" started for ${guestLabel}`,
        taskNode: res.node,
        taskUpid: res.upid,
      });
    } catch (err) {
      if (guestIdentityKey !== reqKey) {
        return;
      }
      const msg = err instanceof Error ? err.message : 'Failed to roll back snapshot';
      actionError = msg;
      onNotify({
        tone: 'err',
        message: `Rollback failed for ${guestLabel}: ${msg}`,
      });
    } finally {
      if (guestIdentityKey === reqKey) {
        submitting = false;
      }
    }
  }

  async function executeDelete(snapName: string): Promise<void> {
    if (rowActionDisabled) {
      return;
    }
    const reqNode = node;
    const reqType = type;
    const reqVmid = vmid;
    const reqKey = guestIdentityKey;

    submitting = true;
    actionError = '';

    try {
      const res = await deleteSnapshot(reqNode, reqType, reqVmid, snapName);
      if (guestIdentityKey !== reqKey) {
        return;
      }
      const resolvedSnap = res.snapshot || snapName;
      activeTask = {
        node: res.node,
        upid: res.upid,
        action: res.action || 'snapshot_delete',
        snapshot: resolvedSnap,
        status: 'running',
        exitStatus: '',
      };
      onNotify({
        tone: 'ok',
        message: `Deletion of snapshot "${resolvedSnap}" started for ${guestLabel}`,
        taskNode: res.node,
        taskUpid: res.upid,
      });
    } catch (err) {
      if (guestIdentityKey !== reqKey) {
        return;
      }
      const msg = err instanceof Error ? err.message : 'Failed to delete snapshot';
      actionError = msg;
      onNotify({
        tone: 'err',
        message: `Delete snapshot failed for ${guestLabel}: ${msg}`,
      });
    } finally {
      if (guestIdentityKey === reqKey) {
        submitting = false;
      }
    }
  }

  function requestRollback(snap: SnapshotItem): void {
    if (rowActionDisabled || snap.current) {
      return;
    }
    onRequestConfirm({
      title: `Rollback ${guestLabel} to snapshot ${snap.name}?`,
      description:
        'Rolling back restores the guest disk and configuration to this snapshot. Any state or data changes made since this snapshot will be lost.',
      confirmLabel: 'Rollback',
      tone: 'warn',
      onConfirm: () => {
        void executeRollback(snap.name);
      },
    });
  }

  function requestDelete(snap: SnapshotItem): void {
    if (rowActionDisabled || snap.current) {
      return;
    }
    onRequestConfirm({
      title: `Delete snapshot ${snap.name} on ${guestLabel}?`,
      description: 'Deleting this snapshot is permanent and cannot be undone.',
      confirmLabel: 'Delete',
      tone: 'danger',
      onConfirm: () => {
        void executeDelete(snap.name);
      },
    });
  }

  // Reset transient state when switching between guests.
  let previousGuestKey = '';
  $effect(() => {
    if (guestIdentityKey !== previousGuestKey) {
      previousGuestKey = guestIdentityKey;
      snapshots = [];
      error = '';
      name = '';
      nameDirty = false;
      description = '';
      vmstate = false;
      submitting = false;
      actionError = '';
      activeTask = null;
    }
  });

  // Fetch snapshots on mount, guest change, or manual/task-triggered refresh.
  $effect(() => {
    const reqNode = node;
    const reqType = type;
    const reqVmid = vmid;
    const tick = refreshTick;
    void tick;

    const controller = new AbortController();
    loading = true;
    error = '';

    void fetchSnapshots(reqNode, reqType, reqVmid, controller.signal)
      .then((items) => {
        if (!controller.signal.aborted) {
          snapshots = items;
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          error = err instanceof Error ? err.message : 'Failed to load snapshots';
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

  // Poll active snapshot task every 1500 ms ONLY while activeTask.status === 'running'.
  $effect(() => {
    const currentKey = guestIdentityKey;
    void currentKey;
    const task = activeTask;
    if (!task || task.status !== 'running') {
      return;
    }

    const taskNode = task.node;
    const taskUpid = task.upid;
    const taskAction = task.action;
    const taskSnap = task.snapshot;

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
              action: taskAction,
              snapshot: taskSnap,
              status: 'stopped',
              exitStatus: statusItem.exit_status,
            };
            untrack(() => {
              onNotify({
                tone: 'err',
                message: `${taskActionLabel(taskAction)} "${taskSnap}" failed: ${statusItem.exit_status}`,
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
          const msg = err instanceof Error ? err.message : 'Failed to poll task status';
          activeTask = {
            node: taskNode,
            upid: taskUpid,
            action: taskAction,
            snapshot: taskSnap,
            status: 'stopped',
            exitStatus: msg,
          };
          untrack(() => {
            onNotify({
              tone: 'err',
              message: `Could not confirm snapshot task status: ${msg}`,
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

<section class="detail-section m5-panel" aria-label="Guest snapshots">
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
            {taskActionLabel(activeTask.action)}: <span class="mono-val">{activeTask.snapshot}</span>
          </p>
          {#if activeTask.status !== 'running' && activeTask.exitStatus}
            <p class="m5-task-banner-sub">{activeTask.exitStatus}</p>
          {:else}
            <p class="m5-task-banner-sub">Waiting for Proxmox task completion...</p>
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
      <h3 class="detail-card-title">Create snapshot</h3>
      {#if isTemplate}
        <span class="template-badge">Template</span>
      {:else if readOnly}
        <span class="badge badge-readonly">Read-only</span>
      {/if}
    </div>

    {#if mutationsDisabled}
      <p class="m5-muted-notice" role="note">
        {#if isTemplate}
          Templates cannot be snapshotted or rolled back.
        {:else}
          Read-only mode is active. Snapshot creation, rollback, and deletion are disabled.
        {/if}
      </p>
    {/if}

    {#if actionError}
      <div class="drawer-inline-error" role="alert">
        <p>{actionError}</p>
      </div>
    {/if}

    <form class="m5-form" onsubmit={handleCreateSubmit} novalidate>
      <div class="m5-form-grid">
        <div class="m5-field">
          <label class="m5-label" for="snapshot-name-input">Snapshot name</label>
          <input
            id="snapshot-name-input"
            type="text"
            class="control-input m5-input"
            maxlength="40"
            placeholder="e.g. before-upgrade"
            autocomplete="off"
            spellcheck="false"
            disabled={mutationsDisabled || submitting || activeTaskRunning}
            aria-invalid={showNameError}
            aria-describedby="snapshot-name-hint"
            bind:value={name}
            oninput={handleNameInput}
            onblur={() => {
              nameDirty = true;
            }}
          />
          <p
            id="snapshot-name-hint"
            class="m5-field-hint"
            data-invalid={showNameError ? 'true' : 'false'}
          >
            {#if showNameError}
              {nameValidationMessage(name)}
            {:else}
              ASCII letter first, then letters, digits, <code>_</code>, or <code>-</code> (max 40 chars; <code>current</code> reserved).
            {/if}
          </p>
        </div>

        <div class="m5-field">
          <label class="m5-label" for="snapshot-desc-input">Description (optional)</label>
          <input
            id="snapshot-desc-input"
            type="text"
            class="control-input m5-input"
            maxlength="512"
            placeholder="Notes for this restore point"
            disabled={mutationsDisabled || submitting || activeTaskRunning}
            bind:value={description}
          />
        </div>
      </div>

      <div class="m5-form-footer">
        {#if canIncludeVmstate}
          <label class="m5-checkbox-label">
            <input
              type="checkbox"
              class="select-checkbox"
              disabled={mutationsDisabled || submitting || activeTaskRunning}
              bind:checked={vmstate}
            />
            <span>Include RAM state</span>
          </label>
        {:else}
          <span class="m5-spacer" aria-hidden="true"></span>
        {/if}

        <button type="submit" class="btn-primary" disabled={submitDisabled}>
          {submitting ? 'Starting...' : 'Create snapshot'}
        </button>
      </div>
    </form>
  </article>

  <article class="detail-card m5-list-card">
    <div class="m5-list-header">
      <div class="m5-list-title-group">
        <h3 class="detail-card-title">Snapshots</h3>
        {#if !loading || snapshots.length > 0}
          <span class="drawer-count">{savedSnapshotsCount}</span>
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

    {#if loading && snapshots.length === 0}
      <div class="task-skeleton-list" aria-busy="true">
        <span class="sr-only">Loading snapshots...</span>
        {#each [0, 1, 2] as idx (idx)}
          <div class="task-skeleton-row" aria-hidden="true">
            <div class="skeleton skeleton-title"></div>
            <div class="skeleton skeleton-line"></div>
            <div class="skeleton skeleton-sub"></div>
          </div>
        {/each}
      </div>
    {:else if error && snapshots.length === 0}
      <div class="detail-error-card" role="alert">
        <div>
          <h3>Unable to load snapshots</h3>
          <p>{error}</p>
        </div>
        <button type="button" class="btn-primary" onclick={handleRefresh}>
          Retry
        </button>
      </div>
    {:else if snapshots.length === 0}
      <div class="empty-state m5-empty">
        <h2>No snapshots yet</h2>
        <p>Create a snapshot above to capture a restore point for #{vmid}.</p>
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

      <ul class="m5-snap-list">
        {#each snapshots as snap (`${snap.name}:${snap.current ? '1' : '0'}`)}
          <li class="m5-snap-row" data-current={snap.current ? 'true' : 'false'}>
            <div class="m5-snap-rail" aria-hidden="true">
              <span class="m5-snap-dot"></span>
            </div>

            <div class="m5-snap-body">
              <div class="m5-snap-title-row">
                <span class="m5-snap-name">{snap.name}</span>
                {#if snap.current}
                  <span class="status-badge" data-tone="accent">
                    <span>Current state</span>
                  </span>
                  <span class="m5-here-label">You are here</span>
                {/if}
                {#if snap.vmstate}
                  <span class="spec-item-badge">RAM</span>
                {/if}
                {#if snap.parent}
                  <span class="m5-parent-badge">Parent: {snap.parent}</span>
                {/if}
              </div>

              <div class="m5-snap-meta">
                {#if !snap.current}
                  <span>{formatUnixTimestamp(snap.snaptime)}</span>
                {:else}
                  <span>Active runtime state</span>
                {/if}
              </div>

              {#if snap.description.trim() !== ''}
                <p class="m5-snap-desc">{snap.description.trim()}</p>
              {/if}
            </div>

            {#if !snap.current}
              <div class="m5-snap-actions">
                <button
                  type="button"
                  class="btn-secondary"
                  disabled={rowActionDisabled}
                  onclick={() => requestRollback(snap)}
                >
                  Rollback
                </button>
                <button
                  type="button"
                  class="btn-danger"
                  disabled={rowActionDisabled}
                  onclick={() => requestDelete(snap)}
                >
                  Delete
                </button>
              </div>
            {/if}
          </li>
        {/each}
      </ul>
    {/if}
  </article>
</section>
