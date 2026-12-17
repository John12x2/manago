<script lang="ts">
  import { untrack } from 'svelte';
  import { fetchTaskLog, fetchTasks, fetchTaskStatus } from '../lib/api.ts';
  import { trapFocusKeydown } from '../lib/focus.ts';
  import { formatTaskDuration, formatTaskType, formatUnixTimestamp } from '../lib/format.ts';
  import type { TaskItem, TaskLogEntry } from '../lib/types.ts';

  interface Props {
    open: boolean;
    initialTask: { node: string; upid: string } | null;
    onClose: () => void;
    onRunningCountChange?: (count: number) => void;
  }

  let { open, initialTask, onClose, onRunningCountChange }: Props = $props();

  let drawerEl = $state<HTMLElement | null>(null);
  let closeButton = $state<HTMLButtonElement | null>(null);
  let logViewport = $state<HTMLPreElement | null>(null);

  let tasks = $state<TaskItem[]>([]);
  let listLoading = $state(false);
  let listError = $state('');

  let selectedTarget = $state<{ node: string; upid: string } | null>(null);
  let selectedDetail = $state<TaskItem | null>(null);
  let logLines = $state<TaskLogEntry[]>([]);
  let detailLoading = $state(false);
  let detailError = $state('');
  let logError = $state('');

  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;
  let listAbort: AbortController | null = null;
  let lastInitialKey = '';

  function taskBadgeTone(task: TaskItem): 'ok' | 'warn' | 'err' {
    if (task.status === 'running') {
      return 'warn';
    }
    if (task.exit_status === 'OK') {
      return 'ok';
    }
    return 'err';
  }

  function taskBadgeLabel(task: TaskItem): string {
    if (task.status === 'running') {
      return 'Running';
    }
    if (task.exit_status === 'OK') {
      return 'OK';
    }
    return 'Failed';
  }

  function formatTargetId(id: string): string {
    const trimmed = id.trim();
    if (!trimmed) {
      return 'Node';
    }
    return /^\d+$/.test(trimmed) ? `#${trimmed}` : trimmed;
  }

  function isSelected(task: TaskItem): boolean {
    return (
      selectedTarget !== null &&
      selectedTarget.upid === task.upid &&
      selectedTarget.node === task.node
    );
  }

  function patchTaskInList(updated: TaskItem): void {
    const idx = tasks.findIndex((t) => t.upid === updated.upid && t.node === updated.node);
    if (idx >= 0) {
      const next = tasks.slice();
      next[idx] = { ...next[idx], ...updated };
      tasks = next;
      onRunningCountChange?.(next.filter((t) => t.status === 'running').length);
    }
  }

  async function loadTaskList(silent: boolean): Promise<void> {
    listAbort?.abort();
    const controller = new AbortController();
    listAbort = controller;

    if (!silent) {
      listLoading = true;
    }
    listError = '';

    try {
      const items = await fetchTasks(controller.signal);
      if (controller.signal.aborted) {
        return;
      }
      tasks = items;
      onRunningCountChange?.(items.filter((t) => t.status === 'running').length);
    } catch (err) {
      if (controller.signal.aborted) {
        return;
      }
      listError = err instanceof Error ? err.message : 'Failed to load recent tasks';
    } finally {
      if (!controller.signal.aborted) {
        listLoading = false;
      }
    }
  }

  function selectTask(task: TaskItem): void {
    selectedTarget = { node: task.node, upid: task.upid };
  }

  function clearSelection(): void {
    selectedTarget = null;
    selectedDetail = null;
    logLines = [];
    detailError = '';
    logError = '';
  }

  function handleWindowKeydown(event: KeyboardEvent): void {
    if (!open) {
      return;
    }
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      onClose();
      return;
    }
    if (event.key === 'Tab') {
      trapFocusKeydown(event, drawerEl);
    }
  }

  function handleBackdropClick(event: MouseEvent): void {
    if (event.target === event.currentTarget) {
      onClose();
    }
  }

  // Open/close lifecycle: focus management and fetching the recent task list.
  $effect(() => {
    if (open && !wasOpen) {
      wasOpen = true;
      previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      selectedTarget = initialTask ? { node: initialTask.node, upid: initialTask.upid } : null;
      lastInitialKey = initialTask ? `${initialTask.node}:${initialTask.upid}` : '';
      queueMicrotask(() => {
        closeButton?.focus();
      });
      void loadTaskList(false);
    } else if (!open && wasOpen) {
      wasOpen = false;
      lastInitialKey = '';
      listAbort?.abort();
      listAbort = null;
      if (previousFocus && previousFocus.isConnected) {
        previousFocus.focus();
      }
      previousFocus = null;
    }
  });

  // Allow clicking "View log" on a new toast while the drawer is already open.
  $effect(() => {
    if (!open || !initialTask) {
      return;
    }
    const nextKey = `${initialTask.node}:${initialTask.upid}`;
    if (nextKey !== lastInitialKey) {
      lastInitialKey = nextKey;
      selectedTarget = { node: initialTask.node, upid: initialTask.upid };
    }
  });

  // Poll selected task status + log every 1500ms ONLY while drawer is open and task is running.
  $effect(() => {
    if (!open || !selectedTarget) {
      return;
    }

    const { node, upid } = selectedTarget;
    const controller = new AbortController();
    let pollTimer: number | null = null;
    let pollInFlight = false;
    let disposed = false;

    const existing = untrack(() => tasks.find((t) => t.upid === upid && t.node === node) ?? null);
    selectedDetail = existing;
    logLines = [];
    detailError = '';
    logError = '';
    detailLoading = true;

    const stopPolling = (): void => {
      if (pollTimer !== null) {
        window.clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    const scrollLogToBottom = (): void => {
      queueMicrotask(() => {
        if (logViewport) {
          logViewport.scrollTop = logViewport.scrollHeight;
        }
      });
    };

    const pollOnce = async (isInitial: boolean): Promise<void> => {
      if (disposed || (!isInitial && pollInFlight)) {
        return;
      }
      if (!isInitial) {
        pollInFlight = true;
      }

      const [statusRes, logRes] = await Promise.allSettled([
        fetchTaskStatus(node, upid, controller.signal),
        fetchTaskLog(node, upid, undefined, undefined, controller.signal),
      ]);

      if (!isInitial) {
        pollInFlight = false;
      }
      if (disposed || controller.signal.aborted) {
        return;
      }

      if (isInitial) {
        detailLoading = false;
      }

      if (logRes.status === 'fulfilled') {
        logLines = logRes.value;
        logError = '';
        scrollLogToBottom();
      } else if (isInitial) {
        logError =
          logRes.reason instanceof Error ? logRes.reason.message : 'Failed to load task log';
      }

      if (statusRes.status === 'fulfilled') {
        const statusItem = statusRes.value;
        selectedDetail = statusItem;
        detailError = '';
        patchTaskInList(statusItem);

        if (statusItem.status === 'running') {
          if (isInitial && pollTimer === null) {
            pollTimer = window.setInterval(() => {
              void pollOnce(false);
            }, 1500);
          }
        } else {
          const wasPolling = pollTimer !== null;
          stopPolling();
          if (wasPolling || existing?.status === 'running') {
            void loadTaskList(true);
          }
        }
      } else {
        detailError =
          statusRes.reason instanceof Error
            ? statusRes.reason.message
            : 'Failed to load task status';
        stopPolling();
      }
    };

    void pollOnce(true);

    return () => {
      disposed = true;
      stopPolling();
      controller.abort();
    };
  });

  function handleRefresh(): void {
    void loadTaskList(false);
    if (selectedTarget) {
      // Re-assigning a fresh object refreshes the selected task status/log once.
      selectedTarget = { ...selectedTarget };
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if open}
  <div class="drawer-backdrop" role="presentation" onclick={handleBackdropClick}>
    <div bind:this={drawerEl} class="tasks-drawer" role="dialog" aria-modal="true" aria-label="Recent tasks">
      <header class="drawer-header">
        <div class="drawer-title-group">
          <h2 class="drawer-title">Recent tasks</h2>
          {#if tasks.length > 0}
            <span class="drawer-count">{tasks.length}</span>
          {/if}
        </div>
        <div class="drawer-header-actions">
          <button type="button" class="btn-secondary drawer-refresh-btn" onclick={handleRefresh}>
            <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
              <path
                fill-rule="evenodd"
                d="M15.312 11.424a5.5 5.5 0 0 1-9.201 2.466l-.312-.311h2.433a.75.75 0 0 0 0-1.5H3.989a.75.75 0 0 0-.75.75v4.242a.75.75 0 0 0 1.5 0v-2.43l.31.31a7 7 0 0 0 11.712-3.138.75.75 0 0 0-1.449-.39Zm1.23-3.723a.75.75 0 0 0 .219-.53V2.929a.75.75 0 0 0-1.5 0V5.36l-.31-.31A7 7 0 0 0 3.239 8.188a.75.75 0 1 0 1.448.389A5.5 5.5 0 0 1 13.89 6.11l.311.31h-2.432a.75.75 0 0 0 0 1.5h4.243a.75.75 0 0 0 .53-.219Z"
                clip-rule="evenodd"
              />
            </svg>
            <span>Refresh</span>
          </button>

          <button
            bind:this={closeButton}
            type="button"
            class="btn-secondary drawer-close-btn"
            aria-label="Close recent tasks"
            onclick={onClose}
          >
            <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
              <path
                d="M6.28 5.22a.75.75 0 0 0-1.06 1.06L8.94 10l-3.72 3.72a.75.75 0 1 0 1.06 1.06L10 11.06l3.72 3.72a.75.75 0 1 0 1.06-1.06L11.06 10l3.72-3.72a.75.75 0 0 0-1.06-1.06L10 8.94 6.28 5.22Z"
              />
            </svg>
          </button>
        </div>
      </header>

      <div class="drawer-body" data-has-selection={selectedTarget !== null}>
        <section class="task-list-pane" aria-label="Task list">
          {#if listLoading && tasks.length === 0}
            <div class="task-skeleton-list" aria-busy="true">
              <span class="sr-only">Loading recent tasks...</span>
              {#each [0, 1, 2, 3, 4] as idx (idx)}
                <div class="task-skeleton-row" aria-hidden="true">
                  <div class="skeleton skeleton-pill"></div>
                  <div class="skeleton skeleton-line"></div>
                  <div class="skeleton skeleton-sub"></div>
                </div>
              {/each}
            </div>
          {:else if listError && tasks.length === 0}
            <div class="drawer-inline-error" role="alert">
              <p>{listError}</p>
              <button type="button" class="btn-secondary" onclick={() => loadTaskList(false)}>
                Retry
              </button>
            </div>
          {:else if tasks.length === 0}
            <div class="drawer-empty">
              <p>No recent tasks reported by the Proxmox cluster.</p>
            </div>
          {:else}
            {#if listError}
              <div class="drawer-inline-error" role="alert">
                <p>{listError}</p>
              </div>
            {/if}
            <ul class="task-list">
              {#each tasks as task (task.upid)}
                {@const tone = taskBadgeTone(task)}
                {@const selected = isSelected(task)}
                <li>
                  <button
                    type="button"
                    class="task-row-btn"
                    aria-pressed={selected}
                    onclick={() => selectTask(task)}
                  >
                    <div class="task-row-top">
                      <span class="status-badge" data-tone={tone}>
                        {#if tone === 'warn'}
                          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                            <path
                              fill-rule="evenodd"
                              d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm.75-11.25a.75.75 0 0 0-1.5 0v3.5c0 .199.079.39.22.53l2.25 2.25a.75.75 0 1 0 1.06-1.06l-2.03-2.03V6.75Z"
                              clip-rule="evenodd"
                            />
                          </svg>
                        {:else if tone === 'ok'}
                          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                            <path
                              fill-rule="evenodd"
                              d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm3.857-9.809a.75.75 0 0 0-1.214-.882l-3.483 4.79-1.88-1.88a.75.75 0 1 0-1.06 1.061l2.5 2.5a.75.75 0 0 0 1.137-.089l4-5.5Z"
                              clip-rule="evenodd"
                            />
                          </svg>
                        {:else}
                          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                            <path
                              fill-rule="evenodd"
                              d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM8.28 7.22a.75.75 0 0 0-1.06 1.06L8.94 10l-1.72 1.72a.75.75 0 1 0 1.06 1.06L10 11.06l1.72 1.72a.75.75 0 1 0 1.06-1.06L11.06 10l1.72-1.72a.75.75 0 0 0-1.06-1.06L10 8.94 8.28 7.22Z"
                              clip-rule="evenodd"
                            />
                          </svg>
                        {/if}
                        <span>{taskBadgeLabel(task)}</span>
                      </span>

                      <span class="task-row-title">{formatTaskType(task.type)}</span>
                      <span class="task-row-target">{formatTargetId(task.id)}</span>
                    </div>

                    <div class="task-row-meta">
                      <span>{task.node}</span>
                      <span>·</span>
                      <span>{task.user || '—'}</span>
                      <span>·</span>
                      <span>{formatUnixTimestamp(task.start_time)}</span>
                      <span>·</span>
                      <span>{formatTaskDuration(task.start_time, task.end_time)}</span>
                    </div>
                  </button>
                </li>
              {/each}
            </ul>
          {/if}
        </section>

        {#if selectedTarget}
          <section class="task-detail-pane" aria-label="Task log viewer">
            <div class="task-detail-header">
              <button
                type="button"
                class="btn-ghost task-back-btn"
                onclick={clearSelection}
              >
                <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                  <path
                    fill-rule="evenodd"
                    d="M17 10a.75.75 0 0 1-.75.75H5.612l4.158 3.96a.75.75 0 1 1-1.04 1.08l-5.5-5.25a.75.75 0 0 1 0-1.08l5.5-5.25a.75.75 0 1 1 1.04 1.08L5.612 9.25H16.25A.75.75 0 0 1 17 10Z"
                    clip-rule="evenodd"
                  />
                </svg>
                <span>All tasks</span>
              </button>

              {#if selectedDetail}
                {@const detailTone = taskBadgeTone(selectedDetail)}
                <div class="task-detail-summary">
                  <div class="task-detail-title-row">
                    <span class="status-badge" data-tone={detailTone}>
                      <span>{taskBadgeLabel(selectedDetail)}</span>
                    </span>
                    <h3 class="task-detail-title">
                      {formatTaskType(selectedDetail.type)} {formatTargetId(selectedDetail.id)}
                    </h3>
                  </div>
                  <p class="task-detail-meta">
                    Node {selectedDetail.node} · {selectedDetail.user || '—'} · Started{' '}
                    {formatUnixTimestamp(selectedDetail.start_time)} · Duration{' '}
                    {formatTaskDuration(selectedDetail.start_time, selectedDetail.end_time)}
                    {#if selectedDetail.status !== 'running' && selectedDetail.exit_status && selectedDetail.exit_status !== 'OK'}
                      · Exit: {selectedDetail.exit_status}
                    {/if}
                  </p>
                </div>
              {:else}
                <div class="task-detail-summary">
                  <h3 class="task-detail-title">Task {selectedTarget.node}</h3>
                  <p class="task-detail-meta">{selectedTarget.upid}</p>
                </div>
              {/if}
            </div>

            {#if detailError}
              <div class="drawer-inline-error" role="alert">
                <p>{detailError}</p>
              </div>
            {/if}

            {#if logError}
              <div class="drawer-inline-error" role="alert">
                <p>{logError}</p>
              </div>
            {/if}

            {#if detailLoading && logLines.length === 0}
              <div class="task-log-skeleton" aria-busy="true">
                <span class="sr-only">Loading task log...</span>
                <div class="skeleton skeleton-line"></div>
                <div class="skeleton skeleton-line"></div>
                <div class="skeleton skeleton-sub"></div>
              </div>
            {:else}
              <pre bind:this={logViewport} class="task-log-viewer">{#if logLines.length === 0}{selectedDetail?.status === 'running' ? 'Waiting for task log output...' : 'No log output recorded.'}{:else}{#each logLines as entry (entry.n)}{`${entry.n}: ${entry.t}\n`}{/each}{/if}</pre>
            {/if}
          </section>
        {:else if tasks.length > 0}
          <div class="task-detail-placeholder">
            <p>Select a task above to inspect its live status and log output.</p>
          </div>
        {/if}
      </div>
    </div>
  </div>
{/if}
