<script lang="ts">
  import { untrack } from 'svelte';
  import {
    fetchGuestDetail,
    fetchGuestRRD,
    fetchTaskLog,
    fetchTasks,
    fetchTaskStatus,
  } from '../lib/api.ts';
  import {
    formatByteRate,
    formatBytes,
    formatOSType,
    formatPercent,
    formatTaskDuration,
    formatTaskType,
    formatUnixTimestamp,
    formatUptime,
  } from '../lib/format.ts';
  import { buildProxmoxGuestUrl } from '../lib/routes.ts';
  import type {
    GuestDetailResponse,
    GuestDetailTab,
    GuestStatus,
    GuestSummary,
    IPStatus,
    PowerAction,
    RRDPoint,
    RRDTimeframe,
    TaskItem,
    TaskLogEntry,
    ToastItem,
  } from '../lib/types.ts';
  import BackupsTab from './BackupsTab.svelte';
  import ResourceChart, { type ChartSeries } from './ResourceChart.svelte';
  import SnapshotsTab from './SnapshotsTab.svelte';

  interface ConfirmRequest {
    title: string;
    description: string;
    targets?: string[];
    confirmLabel: string;
    tone?: 'primary' | 'warn' | 'danger';
    onConfirm: () => void;
  }

  interface Props {
    node: string;
    type: 'qemu' | 'lxc';
    vmid: number;
    tab: GuestDetailTab;
    liveGuest: GuestSummary | null;
    proxmoxUrl?: string;
    readOnly: boolean;
    onBack: () => void;
    onTabChange: (tab: GuestDetailTab) => void;
    onPowerAction: (guest: GuestSummary, action: PowerAction) => void;
    onRequestConfirm: (req: ConfirmRequest) => void;
    onNotify: (toast: Omit<ToastItem, 'id'>) => void;
    onViewTask?: (node: string, upid: string) => void;
  }

  const IP_HINT_GUIDANCE: Record<string, { title: string; detail: string }> = {
    agent_unavailable: {
      title: 'QEMU Guest Agent unavailable',
      detail:
        'Install and start qemu-guest-agent inside the VM and enable the Guest Agent option in Proxmox to display live interface addresses.',
    },
    permission_denied: {
      title: 'Insufficient Proxmox API permissions',
      detail:
        'The configured API token lacks permission to query guest network interfaces (VM.Monitor / VM.Audit).',
    },
    stopped: {
      title: 'Guest is stopped',
      detail: 'Start the guest to inspect live runtime IP addresses.',
    },
    dhcp_stopped: {
      title: 'Dynamic IP unavailable while stopped',
      detail:
        'This container uses DHCP; live interface addresses are only reported while the container is running.',
    },
    unavailable: {
      title: 'Network addresses unavailable',
      detail: 'No live interface addresses were reported by Proxmox for this guest.',
    },
  };

  let {
    node,
    type,
    vmid,
    tab,
    liveGuest,
    proxmoxUrl,
    readOnly,
    onBack,
    onTabChange,
    onPowerAction,
    onRequestConfirm,
    onNotify,
    onViewTask,
  }: Props = $props();

  let detail = $state<GuestDetailResponse | null>(null);
  let detailLoading = $state(true);
  let detailError = $state('');
  let detailRefreshTick = $state(0);

  let timeframe = $state<RRDTimeframe>('hour');
  let rrdPoints = $state<RRDPoint[]>([]);
  let rrdLoading = $state(true);
  let rrdError = $state('');
  let rrdRefreshTick = $state(0);

  let copiedIpKey = $state<string | null>(null);
  let copyTimer: number | null = null;

  // Tasks tab state
  let guestTasks = $state<TaskItem[]>([]);
  let tasksLoading = $state(false);
  let tasksError = $state('');
  let tasksRefreshTick = $state(0);
  let selectedTaskTarget = $state<{ node: string; upid: string } | null>(null);
  let selectedTaskDetail = $state<TaskItem | null>(null);
  let taskLogLines = $state<TaskLogEntry[]>([]);
  let taskDetailLoading = $state(false);
  let taskDetailError = $state('');
  let taskLogError = $state('');
  let logViewport = $state<HTMLPreElement | null>(null);

  let guestIdentityKey = $derived(`${node}:${type}:${vmid}`);

  let effectiveStatus = $derived<GuestStatus>(
    liveGuest?.status ?? detail?.status.status ?? 'unknown',
  );
  let effectiveTemplate = $derived(
    Boolean(liveGuest?.template ?? detail?.status.template ?? detail?.config.template),
  );
  let effectiveLock = $derived((liveGuest?.lock || detail?.status.lock || '').trim());
  let guestTypeLabel = $derived(type === 'lxc' ? 'LXC' : 'VM');
  let displayName = $derived.by(() => {
    const raw =
      liveGuest?.name?.trim() ||
      detail?.status.name?.trim() ||
      detail?.config.name?.trim() ||
      '';
    return raw || `${guestTypeLabel} ${vmid}`;
  });
  let externalUrl = $derived(buildProxmoxGuestUrl(detail?.proxmox_url || proxmoxUrl, type, vmid));

  // Prefer live SSE telemetry when present, fall back to /detail snapshot.
  let liveCpu = $derived(liveGuest ? liveGuest.cpu : (detail?.status.cpu ?? 0));
  let liveCpuCount = $derived(
    liveGuest?.max_cpu ??
      detail?.status.cpus ??
      (detail ? detail.config.cores * Math.max(1, detail.config.sockets) : 0),
  );
  let liveMem = $derived(liveGuest ? liveGuest.mem : (detail?.status.mem ?? 0));
  let liveMaxMem = $derived(
    liveGuest?.max_mem ??
      detail?.status.max_mem ??
      (detail ? detail.config.memory_mb * 1024 * 1024 : 0),
  );
  let liveDisk = $derived(liveGuest ? liveGuest.disk : (detail?.status.disk ?? 0));
  let liveMaxDisk = $derived(liveGuest ? liveGuest.max_disk : (detail?.status.max_disk ?? 0));
  let liveUptime = $derived(liveGuest ? liveGuest.uptime : (detail?.status.uptime ?? 0));
  let cpuPct = $derived(clampPercent(liveCpu));
  let memPct = $derived(clampPercent(safeRatio(liveMem, liveMaxMem)));
  let diskPct = $derived(clampPercent(safeRatio(liveDisk, liveMaxDisk)));

  let isTransientState = $derived(
    effectiveStatus === 'starting' || effectiveStatus === 'stopping',
  );
  let controlsLocked = $derived(readOnly || effectiveTemplate || isTransientState);
  let canStart = $derived(!controlsLocked && effectiveStatus !== 'running');
  let canShutdown = $derived(
    !controlsLocked && effectiveStatus !== 'stopped' && effectiveStatus !== 'paused',
  );
  let canReboot = $derived(
    !controlsLocked && effectiveStatus !== 'stopped' && effectiveStatus !== 'paused',
  );
  let canForceStop = $derived(!controlsLocked && effectiveStatus !== 'stopped');

  function statusTone(status: GuestStatus): 'ok' | 'warn' | 'accent' | 'muted' {
    switch (status) {
      case 'running':
        return 'ok';
      case 'starting':
        return 'accent';
      case 'paused':
      case 'stopping':
        return 'warn';
      default:
        return 'muted';
    }
  }

  function statusLabel(status: GuestStatus): string {
    switch (status) {
      case 'running':
        return 'Running';
      case 'stopped':
        return 'Stopped';
      case 'paused':
        return 'Paused';
      case 'starting':
        return 'Starting';
      case 'stopping':
        return 'Stopping';
      default:
        return 'Unknown';
    }
  }

  function clampPercent(ratio: number): number {
    if (!Number.isFinite(ratio) || ratio <= 0) {
      return 0;
    }
    return Math.min(100, Math.max(0, ratio * 100));
  }

  function safeRatio(used: number, max: number): number {
    if (!Number.isFinite(used) || !Number.isFinite(max) || max <= 0 || used <= 0) {
      return 0;
    }
    return used / max;
  }

  function buildActionGuest(): GuestSummary {
    if (liveGuest) {
      return liveGuest;
    }
    const s = detail?.status;
    return {
      id: `${type}/${vmid}`,
      vmid,
      node,
      type,
      name: displayName,
      status: effectiveStatus,
      cpu: liveCpu,
      max_cpu: liveCpuCount,
      mem: liveMem,
      max_mem: liveMaxMem,
      disk: liveDisk,
      max_disk: liveMaxDisk,
      uptime: liveUptime,
      tags: s?.tags ?? detail?.config.tags ?? [],
      template: effectiveTemplate,
      lock: effectiveLock,
    };
  }

  function triggerPower(action: PowerAction): void {
    onPowerAction(buildActionGuest(), action);
  }

  function handleOverviewRefresh(): void {
    detailRefreshTick += 1;
    rrdRefreshTick += 1;
  }

  function handleRetryDetail(): void {
    detailRefreshTick += 1;
  }

  function handleRetryRRD(): void {
    rrdRefreshTick += 1;
  }

  function handleRefreshTasks(): void {
    tasksRefreshTick += 1;
    if (selectedTaskTarget) {
      selectedTaskTarget = { ...selectedTaskTarget };
    }
  }

  async function copyIpAddress(key: string, address: string): Promise<void> {
    if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
      return;
    }
    try {
      await navigator.clipboard.writeText(address);
      copiedIpKey = key;
      if (copyTimer !== null) {
        window.clearTimeout(copyTimer);
      }
      copyTimer = window.setTimeout(() => {
        copiedIpKey = null;
        copyTimer = null;
      }, 1800);
    } catch {
      // Clipboard write rejected (e.g. non-secure context or denied permission).
    }
  }

  function resolveIpHint(
    ipHint: string,
    ipStatus: IPStatus,
  ): { title: string; detail: string } | null {
    const trimmed = ipHint.trim();
    if (!trimmed) {
      return null;
    }
    if (Object.hasOwn(IP_HINT_GUIDANCE, trimmed)) {
      return IP_HINT_GUIDANCE[trimmed];
    }
    const statusTitle =
      Object.hasOwn(IP_HINT_GUIDANCE, ipStatus) && ipStatus !== 'ok'
        ? IP_HINT_GUIDANCE[ipStatus].title
        : 'IP address notice';
    return {
      title: statusTitle,
      detail: trimmed,
    };
  }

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

  function patchGuestTask(updated: TaskItem): void {
    const idx = guestTasks.findIndex((t) => t.upid === updated.upid && t.node === updated.node);
    if (idx >= 0) {
      const next = guestTasks.slice();
      next[idx] = { ...next[idx], ...updated };
      guestTasks = next;
    }
  }

  // Derived RRD chart series
  let chartTimestamps = $derived(rrdPoints.map((p) => p.time));

  let cpuSeries = $derived<ChartSeries[]>([
    {
      label: 'CPU',
      colorVar: '--accent-ink',
      values: rrdPoints.map((p) =>
        p.cpu === null || !Number.isFinite(p.cpu)
          ? null
          : Math.max(0, Math.min(100, p.cpu * 100)),
      ),
      fillArea: true,
    },
  ]);

  let memMaxHint = $derived.by(() => {
    let maxAlloc = liveMaxMem > 0 ? liveMaxMem : 0;
    for (const p of rrdPoints) {
      if (p.maxmem !== null && Number.isFinite(p.maxmem) && p.maxmem > maxAlloc) {
        maxAlloc = p.maxmem;
      }
    }
    return maxAlloc > 0 ? maxAlloc : undefined;
  });

  let memSeries = $derived.by<ChartSeries[]>(() => {
    const list: ChartSeries[] = [
      {
        label: 'Used',
        colorVar: '--accent-ink',
        values: rrdPoints.map((p) => p.mem),
        fillArea: true,
      },
    ];
    const hasMaxMem = rrdPoints.some((p) => p.maxmem !== null && Number.isFinite(p.maxmem));
    if (hasMaxMem) {
      list.push({
        label: 'Allocated',
        colorVar: '--text-muted',
        values: rrdPoints.map((p) => p.maxmem),
        fillArea: false,
        dashed: true,
      });
    }
    return list;
  });

  let netSeries = $derived<ChartSeries[]>([
    {
      label: 'Inbound',
      colorVar: '--accent-ink',
      values: rrdPoints.map((p) => p.netin),
      fillArea: true,
    },
    {
      label: 'Outbound',
      colorVar: '--chart-secondary',
      values: rrdPoints.map((p) => p.netout),
      fillArea: false,
    },
  ]);

  let diskSeries = $derived<ChartSeries[]>([
    {
      label: 'Read',
      colorVar: '--accent-ink',
      values: rrdPoints.map((p) => p.diskread),
      fillArea: true,
    },
    {
      label: 'Write',
      colorVar: '--chart-amber',
      values: rrdPoints.map((p) => p.diskwrite),
      fillArea: false,
    },
  ]);

  // Reset per-guest transient state when navigating between different guests.
  let previousGuestKey = '';
  $effect(() => {
    if (guestIdentityKey !== previousGuestKey) {
      previousGuestKey = guestIdentityKey;
      detail = null;
      rrdPoints = [];
      guestTasks = [];
      selectedTaskTarget = null;
      selectedTaskDetail = null;
      taskLogLines = [];
      tasksError = '';
      taskDetailError = '';
      taskLogError = '';
    }
  });

  // Cleanup copy feedback timer on unmount.
  $effect(() => {
    return () => {
      if (copyTimer !== null) {
        window.clearTimeout(copyTimer);
        copyTimer = null;
      }
    };
  });

  // Fetch /detail ONCE on mount, guest change, or manual Refresh (never polled).
  $effect(() => {
    const reqNode = node;
    const reqType = type;
    const reqVmid = vmid;
    const tick = detailRefreshTick;
    void tick;

    const controller = new AbortController();
    detailLoading = true;
    detailError = '';

    void fetchGuestDetail(reqNode, reqType, reqVmid, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          detail = res;
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          detailError = err instanceof Error ? err.message : 'Failed to load guest details';
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          detailLoading = false;
        }
      });

    return () => {
      controller.abort();
    };
  });

  // Fetch /rrddata ONCE when on Overview tab, on guest/timeframe change, or manual Refresh (never polled).
  $effect(() => {
    if (tab !== 'overview') {
      return;
    }
    const reqNode = node;
    const reqType = type;
    const reqVmid = vmid;
    const reqTimeframe = timeframe;
    const tick = rrdRefreshTick;
    void tick;

    const controller = new AbortController();
    rrdLoading = true;
    rrdError = '';

    void fetchGuestRRD(reqNode, reqType, reqVmid, reqTimeframe, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          rrdPoints = res.points ?? [];
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          rrdError = err instanceof Error ? err.message : 'Failed to load resource metrics';
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          rrdLoading = false;
        }
      });

    return () => {
      controller.abort();
    };
  });

  // Fetch guest-scoped task list when tab === 'tasks' (or guest/refresh changes).
  $effect(() => {
    if (tab !== 'tasks') {
      return;
    }
    const reqNode = node;
    const reqVmid = vmid;
    const tick = tasksRefreshTick;
    void tick;

    const controller = new AbortController();
    tasksLoading = true;
    tasksError = '';

    void fetchTasks(controller.signal, { node: reqNode, vmid: reqVmid })
      .then((items) => {
        if (controller.signal.aborted) {
          return;
        }
        guestTasks = items;
        if (items.length > 0 && !untrack(() => selectedTaskTarget)) {
          selectedTaskTarget = { node: items[0].node, upid: items[0].upid };
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          tasksError = err instanceof Error ? err.message : 'Failed to load guest tasks';
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          tasksLoading = false;
        }
      });

    return () => {
      controller.abort();
    };
  });

  // Poll selected task status + log every 1500ms ONLY while tab === 'tasks' AND task status === 'running'.
  $effect(() => {
    if (tab !== 'tasks' || !selectedTaskTarget) {
      return;
    }

    const { node: taskNode, upid } = selectedTaskTarget;
    const controller = new AbortController();
    let pollTimer: number | null = null;
    let pollInFlight = false;
    let disposed = false;

    const existing = untrack(
      () => guestTasks.find((t) => t.upid === upid && t.node === taskNode) ?? null,
    );
    selectedTaskDetail = existing;
    taskLogLines = [];
    taskDetailError = '';
    taskLogError = '';
    taskDetailLoading = true;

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
        fetchTaskStatus(taskNode, upid, controller.signal),
        fetchTaskLog(taskNode, upid, undefined, undefined, controller.signal),
      ]);

      if (!isInitial) {
        pollInFlight = false;
      }
      if (disposed || controller.signal.aborted) {
        return;
      }

      if (isInitial) {
        taskDetailLoading = false;
      }

      if (logRes.status === 'fulfilled') {
        taskLogLines = logRes.value;
        taskLogError = '';
        scrollLogToBottom();
      } else if (isInitial) {
        taskLogError =
          logRes.reason instanceof Error ? logRes.reason.message : 'Failed to load task log';
      }

      if (statusRes.status === 'fulfilled') {
        const statusItem = statusRes.value;
        selectedTaskDetail = statusItem;
        taskDetailError = '';
        patchGuestTask(statusItem);

        if (statusItem.status === 'running') {
          if (isInitial && pollTimer === null) {
            pollTimer = window.setInterval(() => {
              void pollOnce(false);
            }, 1500);
          }
        } else {
          stopPolling();
        }
      } else {
        taskDetailError =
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
</script>

<div class="detail-page">
  <header class="detail-header">
    <div class="detail-header-nav">
      <button type="button" class="btn-ghost detail-back-btn" onclick={onBack}>
        <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
          <path
            fill-rule="evenodd"
            d="M17 10a.75.75 0 0 1-.75.75H5.612l4.158 3.96a.75.75 0 1 1-1.04 1.08l-5.5-5.25a.75.75 0 0 1 0-1.08l5.5-5.25a.75.75 0 1 1 1.04 1.08L5.612 9.25H16.25A.75.75 0 0 1 17 10Z"
            clip-rule="evenodd"
          />
        </svg>
        <span>Guests</span>
      </button>
    </div>

    <div class="detail-header-main">
      <div class="detail-identity">
        <div class="detail-title-row">
          <h2 class="detail-title">{displayName}</h2>
          <span class="detail-vmid">#{vmid}</span>
          <span class="status-badge" data-tone={statusTone(effectiveStatus)}>
            <span>{statusLabel(effectiveStatus)}</span>
          </span>
        </div>
        <div class="detail-meta-badges">
          <span class="type-badge" data-type={type}>{guestTypeLabel}</span>
          <span class="node-label">Node: {node}</span>
          {#if effectiveTemplate}
            <span class="template-badge">Template</span>
          {/if}
          {#if effectiveLock}
            <span class="lock-badge">Locked: {effectiveLock}</span>
          {/if}
        </div>
      </div>

      <div class="detail-actions">
        <div class="detail-power-group" role="group" aria-label="Power actions">
          <button
            type="button"
            class="btn-primary"
            disabled={!canStart}
            onclick={() => triggerPower('start')}
          >
            Start
          </button>
          <button
            type="button"
            class="btn-secondary"
            disabled={!canShutdown}
            onclick={() => triggerPower('shutdown')}
          >
            Shutdown
          </button>
          <button
            type="button"
            class="btn-secondary"
            disabled={!canReboot}
            onclick={() => triggerPower('reboot')}
          >
            Reboot
          </button>
          <button
            type="button"
            class="btn-danger"
            disabled={!canForceStop}
            onclick={() => triggerPower('stop')}
          >
            Force Stop
          </button>
        </div>

        {#if externalUrl}
          <a
            class="btn-secondary detail-proxmox-link"
            href={externalUrl}
            target="_blank"
            rel="noopener noreferrer"
          >
            <span>Open in Proxmox</span>
            <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
              <path
                fill-rule="evenodd"
                d="M4.25 5.5a.75.75 0 0 0-.75.75v8.5c0 .414.336.75.75.75h8.5a.75.75 0 0 0 .75-.75v-4a.75.75 0 0 1 1.5 0v4A2.25 2.25 0 0 1 12.75 17h-8.5A2.25 2.25 0 0 1 2 14.75v-8.5A2.25 2.25 0 0 1 4.25 4h5a.75.75 0 0 1 0 1.5h-5Zm7.25-.75a.75.75 0 0 1 .75-.75h3.5a.75.75 0 0 1 .75.75v3.5a.75.75 0 0 1-1.5 0V6.31l-5.47 5.47a.75.75 0 0 1-1.06-1.06l5.47-5.47H12.25a.75.75 0 0 1-.75-.75Z"
                clip-rule="evenodd"
              />
            </svg>
          </a>
        {/if}
      </div>
    </div>

    <div class="detail-tabs" role="tablist" aria-label="Guest sections">
      <button
        type="button"
        role="tab"
        class="detail-tab"
        aria-selected={tab === 'overview'}
        onclick={() => onTabChange('overview')}
      >
        Overview
      </button>
      <button
        type="button"
        role="tab"
        class="detail-tab"
        aria-selected={tab === 'snapshots'}
        onclick={() => onTabChange('snapshots')}
      >
        Snapshots
      </button>
      <button
        type="button"
        role="tab"
        class="detail-tab"
        aria-selected={tab === 'backups'}
        onclick={() => onTabChange('backups')}
      >
        Backups
      </button>
      <button
        type="button"
        role="tab"
        class="detail-tab"
        aria-selected={tab === 'tasks'}
        onclick={() => onTabChange('tasks')}
      >
        Tasks
      </button>
    </div>
  </header>

  {#if tab === 'overview'}
    <section class="detail-section" aria-label="Guest overview">
      {#if detailLoading && !detail}
        <div class="detail-skeleton-grid" aria-busy="true">
          <span class="sr-only">Loading guest details...</span>
          <div class="detail-card skeleton-block">
            <div class="skeleton skeleton-title"></div>
            <div class="skeleton skeleton-line"></div>
            <div class="skeleton skeleton-bar"></div>
          </div>
          <div class="detail-card skeleton-block">
            <div class="skeleton skeleton-title"></div>
            <div class="skeleton skeleton-line"></div>
            <div class="skeleton skeleton-sub"></div>
          </div>
        </div>
      {:else if detailError && !detail}
        <div class="detail-error-card" role="alert">
          <div>
            <h3>Unable to load guest details</h3>
            <p>{detailError}</p>
          </div>
          <button type="button" class="btn-primary" onclick={handleRetryDetail}>
            Retry
          </button>
        </div>
      {:else}
        {#if detailError}
          <div class="drawer-inline-error" role="alert">
            <p>{detailError}</p>
            <button type="button" class="btn-secondary" onclick={handleRetryDetail}>
              Retry
            </button>
          </div>
        {/if}

        <div class="detail-top-grid">
          <section class="detail-card" aria-label="Live telemetry">
            <div class="detail-card-head">
              <h3 class="detail-card-title">Live telemetry</h3>
              <span class="detail-card-meta">
                {liveGuest ? 'Streaming' : 'Snapshot'}
              </span>
            </div>

            <div class="detail-telemetry-grid">
              <div class="telemetry-tile">
                <div class="metric-head">
                  <span class="metric-label">CPU</span>
                  <span class="metric-value">{formatPercent(liveCpu)}</span>
                </div>
                <div
                  class="meter"
                  role="progressbar"
                  aria-label="CPU usage"
                  aria-valuenow={Math.round(cpuPct)}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <div
                    class="meter-fill"
                    data-level={cpuPct >= 85 ? 'high' : cpuPct >= 65 ? 'mid' : 'normal'}
                    style:width={`${cpuPct.toFixed(1)}%`}
                  ></div>
                </div>
                <span class="telemetry-sub">{liveCpuCount} vCPU allocated</span>
              </div>

              <div class="telemetry-tile">
                <div class="metric-head">
                  <span class="metric-label">Memory</span>
                  <span class="metric-value">
                    {formatBytes(liveMem)} / {formatBytes(liveMaxMem)}
                  </span>
                </div>
                <div
                  class="meter"
                  role="progressbar"
                  aria-label="Memory usage"
                  aria-valuenow={Math.round(memPct)}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <div
                    class="meter-fill"
                    data-level={memPct >= 85 ? 'high' : memPct >= 65 ? 'mid' : 'normal'}
                    style:width={`${memPct.toFixed(1)}%`}
                  ></div>
                </div>
                <span class="telemetry-sub">{memPct.toFixed(1)}% used</span>
              </div>

              <div class="telemetry-tile">
                <div class="metric-head">
                  <span class="metric-label">Disk</span>
                  <span class="metric-value">
                    {liveMaxDisk > 0
                      ? `${formatBytes(liveDisk)} / ${formatBytes(liveMaxDisk)}`
                      : '—'}
                  </span>
                </div>
                <div
                  class="meter"
                  role="progressbar"
                  aria-label="Disk usage"
                  aria-valuenow={Math.round(diskPct)}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <div
                    class="meter-fill"
                    data-level={diskPct >= 85 ? 'high' : diskPct >= 65 ? 'mid' : 'normal'}
                    style:width={`${diskPct.toFixed(1)}%`}
                  ></div>
                </div>
                <span class="telemetry-sub">
                  {liveMaxDisk > 0 ? `${diskPct.toFixed(1)}% used` : 'Disk telemetry unavailable'}
                </span>
              </div>

              <div class="telemetry-tile">
                <div class="metric-head">
                  <span class="metric-label">Uptime</span>
                  <span class="metric-value">
                    {formatUptime(liveUptime, effectiveStatus)}
                  </span>
                </div>
                <span class="telemetry-sub">
                  {#if detail?.status.pid && effectiveStatus === 'running'}
                    PID {detail.status.pid}
                  {:else}
                    Status: {statusLabel(effectiveStatus)}
                  {/if}
                </span>
              </div>
            </div>
          </section>

          <section class="detail-card ip-card" aria-label="IP addresses">
            <div class="detail-card-head">
              <h3 class="detail-card-title">IP addresses</h3>
              {#if detail && detail.interfaces.length > 0}
                <span class="detail-card-meta">
                  {detail.interfaces.length} interface{detail.interfaces.length === 1 ? '' : 's'}
                </span>
              {/if}
            </div>

            {#if detail}
              {@const hint = resolveIpHint(detail.ip_hint, detail.ip_status)}
              {#if hint}
                <div class="ip-hint-box" role="status">
                  <p class="ip-hint-title">{hint.title}</p>
                  <p class="ip-hint-detail">{hint.detail}</p>
                </div>
              {/if}

              {#if detail.interfaces.length === 0}
                {#if !hint}
                  <p class="detail-muted-copy">No network interfaces reported for this guest.</p>
                {/if}
              {:else}
                <div class="ip-iface-list">
                  {#each detail.interfaces as iface (iface.name + iface.mac)}
                    <div class="ip-iface-row">
                      <div class="ip-iface-meta">
                        <span class="ip-iface-name">{iface.name}</span>
                        {#if iface.mac}
                          <span class="ip-iface-mac">{iface.mac}</span>
                        {/if}
                      </div>

                      {#if iface.ips.length === 0}
                        <span class="detail-muted-copy">No IP addresses assigned</span>
                      {:else}
                        <div class="ip-pill-list">
                          {#each iface.ips as ip (`${iface.name}:${ip.address}/${ip.prefix}`)}
                            {@const copyKey = `${iface.name}:${ip.address}`}
                            {@const isCopied = copiedIpKey === copyKey}
                            <div class="ip-pill" data-link-local={ip.link_local}>
                              <span class="ip-pill-addr">
                                {ip.address}{ip.prefix > 0 ? `/${ip.prefix}` : ''}
                              </span>
                              {#if ip.link_local}
                                <span class="ip-ll-tag">Link-local</span>
                              {/if}
                              <button
                                type="button"
                                class="copy-btn"
                                aria-label={`Copy IP address ${ip.address}`}
                                onclick={() => copyIpAddress(copyKey, ip.address)}
                              >
                                {isCopied ? 'Copied' : 'Copy'}
                              </button>
                            </div>
                          {/each}
                        </div>
                      {/if}
                    </div>
                  {/each}
                </div>
              {/if}
            {/if}
          </section>
        </div>

        <section class="charts-section" aria-label="Resource graphs">
          <div class="charts-toolbar">
            <div>
              <h3 class="detail-section-title">Resource usage</h3>
            </div>
            <div class="charts-controls">
              <div class="segmented" role="group" aria-label="Chart timeframe">
                <button
                  type="button"
                  class="seg-btn"
                  aria-pressed={timeframe === 'hour'}
                  onclick={() => (timeframe = 'hour')}
                >
                  1h
                </button>
                <button
                  type="button"
                  class="seg-btn"
                  aria-pressed={timeframe === 'day'}
                  onclick={() => (timeframe = 'day')}
                >
                  24h
                </button>
              </div>
              <button
                type="button"
                class="btn-secondary"
                onclick={handleOverviewRefresh}
              >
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
          </div>

          {#if rrdLoading && rrdPoints.length === 0}
            <div class="charts-grid" aria-busy="true">
              <span class="sr-only">Loading resource charts...</span>
              {#each [0, 1, 2, 3] as idx (idx)}
                <div class="chart-card chart-skeleton" aria-hidden="true">
                  <div class="skeleton skeleton-title"></div>
                  <div class="skeleton skeleton-chart-area"></div>
                </div>
              {/each}
            </div>
          {:else if rrdError && rrdPoints.length === 0}
            <div class="detail-error-card" role="alert">
              <div>
                <h3>Unable to load resource charts</h3>
                <p>{rrdError}</p>
              </div>
              <button type="button" class="btn-primary" onclick={handleRetryRRD}>
                Retry
              </button>
            </div>
          {:else}
            {#if rrdError}
              <div class="drawer-inline-error" role="alert">
                <p>{rrdError}</p>
                <button type="button" class="btn-secondary" onclick={handleRetryRRD}>
                  Retry
                </button>
              </div>
            {/if}

            <div class="charts-grid">
              <ResourceChart
                title="CPU usage"
                subtitle={timeframe === 'hour' ? 'Last hour' : 'Last 24 hours'}
                {timeframe}
                timestamps={chartTimestamps}
                series={cpuSeries}
                yMaxHint={100}
                formatValue={(v) => `${v.toFixed(1)}%`}
              />
              <ResourceChart
                title="Memory"
                subtitle={timeframe === 'hour' ? 'Last hour' : 'Last 24 hours'}
                {timeframe}
                timestamps={chartTimestamps}
                series={memSeries}
                yMaxHint={memMaxHint}
                formatValue={formatBytes}
              />
              <ResourceChart
                title="Network I/O"
                subtitle={timeframe === 'hour' ? 'Last hour' : 'Last 24 hours'}
                {timeframe}
                timestamps={chartTimestamps}
                series={netSeries}
                formatValue={formatByteRate}
              />
              <ResourceChart
                title="Disk I/O"
                subtitle={timeframe === 'hour' ? 'Last hour' : 'Last 24 hours'}
                {timeframe}
                timestamps={chartTimestamps}
                series={diskSeries}
                formatValue={formatByteRate}
              />
            </div>
          {/if}
        </section>

        {#if detail}
          {@const cfg = detail.config}
          <section class="spec-section" aria-label="Hardware and configuration">
            <h3 class="detail-section-title">Hardware &amp; configuration</h3>

            <div class="spec-grid">
              <article class="detail-card">
                <div class="detail-card-head">
                  <h4 class="detail-card-title">Compute &amp; OS</h4>
                </div>
                <dl class="spec-dl">
                  <div class="spec-dl-row">
                    <dt>vCPUs</dt>
                    <dd class="mono-val">
                      {cfg.cores} × {Math.max(1, cfg.sockets)} ({cfg.cores * Math.max(1, cfg.sockets)} total)
                      {#if cfg.cpu_type}
                        · {cfg.cpu_type}
                      {/if}
                    </dd>
                  </div>
                  <div class="spec-dl-row">
                    <dt>Memory</dt>
                    <dd class="mono-val">
                      {cfg.memory_mb > 0 ? `${cfg.memory_mb} MiB` : '—'}
                      {#if cfg.balloon_mb > 0}
                        · Balloon {cfg.balloon_mb} MiB
                      {/if}
                      {#if type === 'lxc' || cfg.swap_mb > 0}
                        · Swap {cfg.swap_mb} MiB
                      {/if}
                    </dd>
                  </div>
                  <div class="spec-dl-row">
                    <dt>OS</dt>
                    <dd>{formatOSType(cfg.os_type)}</dd>
                  </div>
                  {#if cfg.arch || cfg.bios || cfg.machine}
                    <div class="spec-dl-row">
                      <dt>Platform</dt>
                      <dd class="mono-val">
                        {[cfg.arch, cfg.bios, cfg.machine].filter(Boolean).join(' · ')}
                      </dd>
                    </div>
                  {/if}
                  <div class="spec-dl-row">
                    <dt>Boot order</dt>
                    <dd class="mono-val">{cfg.boot_order || '—'}</dd>
                  </div>
                  <div class="spec-dl-row">
                    <dt>Start on boot</dt>
                    <dd>{cfg.on_boot ? 'Yes' : 'No'}</dd>
                  </div>
                  {#if type === 'qemu'}
                    <div class="spec-dl-row">
                      <dt>Guest Agent</dt>
                      <dd>{cfg.agent_enabled ? 'Enabled' : 'Disabled'}</dd>
                    </div>
                  {:else}
                    <div class="spec-dl-row">
                      <dt>LXC mode</dt>
                      <dd>{cfg.unprivileged ? 'Unprivileged' : 'Privileged'}</dd>
                    </div>
                    {#if cfg.features.length > 0}
                      <div class="spec-dl-row">
                        <dt>Features</dt>
                        <dd class="mono-val">{cfg.features.join(', ')}</dd>
                      </div>
                    {/if}
                  {/if}
                </dl>
              </article>

              <article class="detail-card">
                <div class="detail-card-head">
                  <h4 class="detail-card-title">Storage &amp; disks</h4>
                  <span class="detail-card-meta">{cfg.disks.length}</span>
                </div>
                {#if cfg.disks.length === 0}
                  <p class="detail-muted-copy">No disks configured.</p>
                {:else}
                  <ul class="spec-list">
                    {#each cfg.disks as disk (disk.id + disk.spec)}
                      <li class="spec-list-item">
                        <div class="spec-item-top">
                          <span class="spec-item-id">{disk.id}</span>
                          {#if disk.size}
                            <span class="spec-item-badge">{disk.size}</span>
                          {/if}
                        </div>
                        <div class="spec-item-meta">
                          <span>Storage: {disk.storage || '—'}</span>
                          {#if disk.mount_point}
                            <span>Mount: {disk.mount_point}</span>
                          {/if}
                        </div>
                      </li>
                    {/each}
                  </ul>
                {/if}
              </article>

              <article class="detail-card">
                <div class="detail-card-head">
                  <h4 class="detail-card-title">Network interfaces</h4>
                  <span class="detail-card-meta">{cfg.nics.length}</span>
                </div>
                {#if cfg.nics.length === 0}
                  <p class="detail-muted-copy">No network interfaces configured.</p>
                {:else}
                  <ul class="spec-list">
                    {#each cfg.nics as nic (nic.id + nic.mac)}
                      <li class="spec-list-item">
                        <div class="spec-item-top">
                          <span class="spec-item-id">
                            {nic.id}{nic.name ? ` (${nic.name})` : ''}
                          </span>
                          {#if nic.bridge}
                            <span class="spec-item-badge">{nic.bridge}</span>
                          {/if}
                        </div>
                        <div class="spec-item-meta">
                          {#if nic.model}
                            <span>Model: {nic.model}</span>
                          {/if}
                          {#if nic.mac}
                            <span>MAC: {nic.mac}</span>
                          {/if}
                          {#if nic.ip}
                            <span>IP: {nic.ip}</span>
                          {/if}
                          {#if nic.ip6}
                            <span>IPv6: {nic.ip6}</span>
                          {/if}
                          {#if nic.vlan > 0}
                            <span>VLAN: {nic.vlan}</span>
                          {/if}
                          <span>Firewall: {nic.firewall ? 'On' : 'Off'}</span>
                        </div>
                      </li>
                    {/each}
                  </ul>
                {/if}
              </article>
            </div>

            {#if cfg.description.trim() !== ''}
              <article class="detail-card spec-notes-card">
                <div class="detail-card-head">
                  <h4 class="detail-card-title">Notes</h4>
                </div>
                <pre class="spec-notes-body">{cfg.description.trim()}</pre>
              </article>
            {/if}
          </section>
        {/if}
      {/if}
    </section>
  {:else if tab === 'snapshots'}
    <SnapshotsTab
      {node}
      {type}
      {vmid}
      guestName={displayName}
      guestStatus={effectiveStatus}
      isTemplate={effectiveTemplate}
      {readOnly}
      {onRequestConfirm}
      {onNotify}
      onViewTask={(taskNode, upid) => onViewTask?.(taskNode, upid)}
    />
  {:else if tab === 'backups'}
    <BackupsTab
      {node}
      {type}
      {vmid}
      guestName={displayName}
      isTemplate={effectiveTemplate}
      {readOnly}
      {onRequestConfirm}
      {onNotify}
      onViewTask={(taskNode, upid) => onViewTask?.(taskNode, upid)}
    />
  {:else}
    <section class="detail-section" aria-label="Guest tasks">
      <div class="detail-tasks-toolbar">
        <h3 class="detail-section-title">Guest tasks</h3>
        <button type="button" class="btn-secondary" onclick={handleRefreshTasks}>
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

      {#if tasksLoading && guestTasks.length === 0}
        <div class="task-skeleton-list" aria-busy="true">
          <span class="sr-only">Loading guest tasks...</span>
          {#each [0, 1, 2, 3] as idx (idx)}
            <div class="task-skeleton-row" aria-hidden="true">
              <div class="skeleton skeleton-pill"></div>
              <div class="skeleton skeleton-line"></div>
              <div class="skeleton skeleton-sub"></div>
            </div>
          {/each}
        </div>
      {:else if tasksError && guestTasks.length === 0}
        <div class="detail-error-card" role="alert">
          <div>
            <h3>Unable to load tasks</h3>
            <p>{tasksError}</p>
          </div>
          <button type="button" class="btn-primary" onclick={handleRefreshTasks}>
            Retry
          </button>
        </div>
      {:else if guestTasks.length === 0}
        <div class="empty-state">
          <h2>No tasks recorded</h2>
          <p>No recent Proxmox tasks were found for #{vmid} on node {node}.</p>
        </div>
      {:else}
        {#if tasksError}
          <div class="drawer-inline-error" role="alert">
            <p>{tasksError}</p>
          </div>
        {/if}

        <div class="detail-tasks-split">
          <div class="detail-tasks-list-pane">
            <ul class="task-list">
              {#each guestTasks as task (task.upid)}
                {@const tone = taskBadgeTone(task)}
                {@const selected =
                  selectedTaskTarget?.upid === task.upid && selectedTaskTarget?.node === task.node}
                <li>
                  <button
                    type="button"
                    class="task-row-btn"
                    aria-pressed={selected}
                    onclick={() => {
                      selectedTaskTarget = { node: task.node, upid: task.upid };
                    }}
                  >
                    <div class="task-row-top">
                      <span class="status-badge" data-tone={tone}>
                        <span>{taskBadgeLabel(task)}</span>
                      </span>
                      <span class="task-row-title">{formatTaskType(task.type)}</span>
                    </div>
                    <div class="task-row-meta">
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
          </div>

          <div class="detail-tasks-log-pane">
            {#if selectedTaskTarget}
              {#if selectedTaskDetail}
                {@const tone = taskBadgeTone(selectedTaskDetail)}
                <div class="task-detail-summary">
                  <div class="task-detail-title-row">
                    <span class="status-badge" data-tone={tone}>
                      <span>{taskBadgeLabel(selectedTaskDetail)}</span>
                    </span>
                    <h4 class="task-detail-title">{formatTaskType(selectedTaskDetail.type)}</h4>
                    {#if onViewTask}
                      <button
                        type="button"
                        class="btn-ghost detail-open-drawer-btn"
                        onclick={() =>
                          onViewTask(selectedTaskTarget!.node, selectedTaskTarget!.upid)}
                      >
                        Open in drawer
                      </button>
                    {/if}
                  </div>
                  <p class="task-detail-meta">
                    Node {selectedTaskDetail.node} · {selectedTaskDetail.user || '—'} · Started{' '}
                    {formatUnixTimestamp(selectedTaskDetail.start_time)} · Duration{' '}
                    {formatTaskDuration(
                      selectedTaskDetail.start_time,
                      selectedTaskDetail.end_time,
                    )}
                    {#if selectedTaskDetail.status !== 'running' && selectedTaskDetail.exit_status && selectedTaskDetail.exit_status !== 'OK'}
                      · Exit: {selectedTaskDetail.exit_status}
                    {/if}
                  </p>
                </div>
              {/if}

              {#if taskDetailError}
                <div class="drawer-inline-error" role="alert">
                  <p>{taskDetailError}</p>
                </div>
              {/if}
              {#if taskLogError}
                <div class="drawer-inline-error" role="alert">
                  <p>{taskLogError}</p>
                </div>
              {/if}

              {#if taskDetailLoading && taskLogLines.length === 0}
                <div class="task-log-skeleton" aria-busy="true">
                  <span class="sr-only">Loading task log...</span>
                  <div class="skeleton skeleton-line"></div>
                  <div class="skeleton skeleton-line"></div>
                  <div class="skeleton skeleton-sub"></div>
                </div>
              {:else}
                <pre bind:this={logViewport} class="task-log-viewer detail-task-log">{#if taskLogLines.length === 0}{selectedTaskDetail?.status === 'running' ? 'Waiting for task log output...' : 'No log output recorded.'}{:else}{#each taskLogLines as entry (entry.n)}{`${entry.n}: ${entry.t}\n`}{/each}{/if}</pre>
              {/if}
            {:else}
              <div class="task-detail-placeholder">
                <p>Select a task to inspect its status and log output.</p>
              </div>
            {/if}
          </div>
        </div>
      {/if}
    </section>
  {/if}
</div>
