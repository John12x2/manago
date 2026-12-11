<script lang="ts">
  import { formatBytes, formatPercent, formatUptime } from '../lib/format.ts';
  import type { NodeSummary } from '../lib/types.ts';

  interface Props {
    nodes: NodeSummary[];
    loading: boolean;
  }

  let { nodes, loading }: Props = $props();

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

  function statusTone(status: string): 'ok' | 'err' | 'muted' {
    switch (status.toLowerCase()) {
      case 'online':
        return 'ok';
      case 'offline':
        return 'err';
      default:
        return 'muted';
    }
  }

  function formatStatusLabel(status: string): string {
    const trimmed = status.trim();
    if (!trimmed) {
      return 'Unknown';
    }
    return trimmed.charAt(0).toUpperCase() + trimmed.slice(1).toLowerCase();
  }
</script>

{#if loading}
  <section class="node-strip" aria-label="Cluster nodes" aria-busy="true">
    <span class="sr-only">Loading node summaries...</span>
    {#each [0, 1] as idx (idx)}
      <article class="node-card skeleton-card" aria-hidden="true">
        <div class="node-card-header">
          <div class="node-title-line">
            <div class="skeleton skeleton-title"></div>
            <div class="skeleton skeleton-pill"></div>
          </div>
          <div class="skeleton skeleton-sub"></div>
        </div>
        <div class="node-metrics">
          <div class="metric-row">
            <div class="skeleton skeleton-line"></div>
            <div class="skeleton skeleton-bar"></div>
          </div>
          <div class="metric-row">
            <div class="skeleton skeleton-line"></div>
            <div class="skeleton skeleton-bar"></div>
          </div>
          <div class="metric-row">
            <div class="skeleton skeleton-line"></div>
            <div class="skeleton skeleton-bar"></div>
          </div>
        </div>
      </article>
    {/each}
  </section>
{:else if nodes.length > 0}
  <section class="node-strip" aria-label="Cluster nodes">
    {#each nodes as node (node.node)}
      {@const tone = statusTone(node.status)}
      {@const cpuPct = clampPercent(node.cpu)}
      {@const memRatio = safeRatio(node.mem, node.max_mem)}
      {@const memPct = clampPercent(memRatio)}
      {@const diskRatio = safeRatio(node.disk, node.max_disk)}
      {@const diskPct = clampPercent(diskRatio)}
      {@const uptimeText = formatUptime(
        node.uptime,
        node.status.toLowerCase() === 'online' ? 'running' : 'stopped',
      )}
      <article class="node-card">
        <header class="node-card-header">
          <div class="node-title-line">
            <h2 class="node-name">{node.node}</h2>
            <span class="status-badge" data-tone={tone}>
              {#if tone === 'ok'}
                <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                  <path
                    fill-rule="evenodd"
                    d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm3.707-9.293a1 1 0 0 0-1.414-1.414L9 10.586 7.707 9.293a1 1 0 0 0-1.414 1.414l2 2a1 1 0 0 0 1.414 0l4-4Z"
                    clip-rule="evenodd"
                  />
                </svg>
              {:else if tone === 'err'}
                <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                  <path
                    fill-rule="evenodd"
                    d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM8.28 7.22a.75.75 0 0 0-1.06 1.06L8.94 10l-1.72 1.72a.75.75 0 1 0 1.06 1.06L10 11.06l1.72 1.72a.75.75 0 1 0 1.06-1.06L11.06 10l1.72-1.72a.75.75 0 0 0-1.06-1.06L10 8.94 8.28 7.22Z"
                    clip-rule="evenodd"
                  />
                </svg>
              {:else}
                <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                  <path
                    fill-rule="evenodd"
                    d="M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0ZM8.94 6.94a.75.75 0 1 1-1.061-1.061 3 3 0 1 1 2.871 5.026v.345a.75.75 0 0 1-1.5 0v-.5c0-.72.57-1.172 1.081-1.287A1.5 1.5 0 1 0 8.94 6.94ZM10 15a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z"
                    clip-rule="evenodd"
                  />
                </svg>
              {/if}
              <span>{formatStatusLabel(node.status)}</span>
            </span>
          </div>
          <span class="node-uptime">Uptime {uptimeText}</span>
        </header>

        <div class="node-metrics">
          <div class="metric-row">
            <div class="metric-head">
              <span class="metric-label">CPU</span>
              <span class="metric-value">
                {formatPercent(node.cpu)}{#if node.max_cpu > 0} · {node.max_cpu} cores{/if}
              </span>
            </div>
            <div
              class="meter"
              role="progressbar"
              aria-label={`${node.node} CPU usage`}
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
          </div>

          <div class="metric-row">
            <div class="metric-head">
              <span class="metric-label">RAM</span>
              <span class="metric-value">
                {formatBytes(node.mem)} / {formatBytes(node.max_mem)}
              </span>
            </div>
            <div
              class="meter"
              role="progressbar"
              aria-label={`${node.node} memory usage`}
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
          </div>

          <div class="metric-row">
            <div class="metric-head">
              <span class="metric-label">Disk</span>
              <span class="metric-value">
                {formatBytes(node.disk)} / {formatBytes(node.max_disk)}
              </span>
            </div>
            <div
              class="meter"
              role="progressbar"
              aria-label={`${node.node} disk usage`}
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
          </div>
        </div>
      </article>
    {/each}
  </section>
{/if}
