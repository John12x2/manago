<script lang="ts">
  import { formatBytes, formatPercent, formatUptime } from '../lib/format.ts';
  import type { GuestStatus, GuestSummary } from '../lib/types.ts';

  interface Props {
    guests: GuestSummary[];
    totalCount: number;
    loading: boolean;
    hasFilters: boolean;
    activeTag: string;
    showNode?: boolean;
    onToggleTag: (tag: string) => void;
    onClearFilters: () => void;
  }

  let {
    guests,
    totalCount,
    loading,
    hasFilters,
    activeTag,
    showNode = true,
    onToggleTag,
    onClearFilters,
  }: Props = $props();

  function guestTypeLabel(type: string): string {
    if (type === 'qemu') {
      return 'VM';
    }
    if (type === 'lxc') {
      return 'LXC';
    }
    return type ? type.toUpperCase() : 'GUEST';
  }

  function guestDisplayName(guest: GuestSummary): string {
    const trimmed = guest.name.trim();
    if (trimmed) {
      return trimmed;
    }
    return `${guestTypeLabel(guest.type)} ${guest.vmid}`;
  }

  function statusTone(status: GuestStatus): 'ok' | 'warn' | 'muted' {
    switch (status) {
      case 'running':
        return 'ok';
      case 'paused':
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
</script>

{#if loading}
  <section class="guest-grid" aria-label="Guests" aria-busy="true">
    <span class="sr-only">Loading guests...</span>
    {#each [0, 1, 2, 3, 4, 5] as idx (idx)}
      <article class="guest-card skeleton-card" aria-hidden="true">
        <div class="guest-card-top">
          <div class="skeleton skeleton-title"></div>
          <div class="skeleton skeleton-pill"></div>
        </div>
        <div class="skeleton skeleton-sub"></div>
        <div class="guest-metrics">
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
{:else if guests.length === 0}
  <section class="empty-state" aria-live="polite">
    {#if totalCount === 0}
      <h2>No guests found</h2>
      <p>No VMs or LXC containers were reported by the Proxmox cluster yet.</p>
    {:else}
      <h2>No matching guests</h2>
      <p>No guests match your current search or filter selection.</p>
      {#if hasFilters}
        <button type="button" class="btn-primary" onclick={onClearFilters}>
          Clear filters
        </button>
      {/if}
    {/if}
  </section>
{:else}
  <section class="guest-grid" aria-label="Guests">
    {#each guests as guest (guest.id || `${guest.type}-${guest.vmid}`)}
      {@const tone = statusTone(guest.status)}
      {@const cpuPct = clampPercent(guest.cpu)}
      {@const memRatio = safeRatio(guest.mem, guest.max_mem)}
      {@const memPct = clampPercent(memRatio)}
      {@const uptimeText = formatUptime(guest.uptime, guest.status)}
      <article class="guest-card" data-status={guest.status}>
        <header class="guest-card-top">
          <div class="guest-identity">
            <div class="guest-name-row">
              <h2 class="guest-name">{guestDisplayName(guest)}</h2>
              <span class="guest-vmid">#{guest.vmid}</span>
            </div>
            <div class="guest-badges-row">
              <span class="type-badge" data-type={guest.type}>{guestTypeLabel(guest.type)}</span>
              {#if guest.template}
                <span class="template-badge">Template</span>
              {/if}
              {#if showNode}
                <span class="node-label">Node: {guest.node}</span>
              {/if}
            </div>
          </div>

          <span class="status-badge" data-tone={tone}>
            {#if guest.status === 'running'}
              <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                <path
                  fill-rule="evenodd"
                  d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM9.555 7.168A1 1 0 0 0 8 8v4a1 1 0 0 0 1.555.832l3-2a1 1 0 0 0 0-1.664l-3-2Z"
                  clip-rule="evenodd"
                />
              </svg>
            {:else if guest.status === 'paused'}
              <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                <path
                  fill-rule="evenodd"
                  d="M2 10a8 8 0 1 1 16 0 8 8 0 0 1-16 0Zm5-2.25A.75.75 0 0 1 7.75 7h.5a.75.75 0 0 1 .75.75v4.5a.75.75 0 0 1-.75.75h-.5a.75.75 0 0 1-.75-.75v-4.5Zm4 0a.75.75 0 0 1 .75-.75h.5a.75.75 0 0 1 .75.75v4.5a.75.75 0 0 1-.75.75h-.5a.75.75 0 0 1-.75-.75v-4.5Z"
                  clip-rule="evenodd"
                />
              </svg>
            {:else if guest.status === 'stopped'}
              <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                <path
                  fill-rule="evenodd"
                  d="M2 10a8 8 0 1 1 16 0 8 8 0 0 1-16 0Zm5-2.25A.75.75 0 0 1 7.75 7h4.5a.75.75 0 0 1 .75.75v4.5a.75.75 0 0 1-.75.75h-4.5a.75.75 0 0 1-.75-.75v-4.5Z"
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
            <span>{statusLabel(guest.status)}</span>
          </span>
        </header>

        {#if guest.status === 'stopped'}
          <p class="guest-spec-line">
            {guest.max_cpu} vCPU · {formatBytes(guest.max_mem)} RAM
          </p>
        {:else}
          <div class="guest-metrics">
            <div class="metric-row">
              <div class="metric-head">
                <span class="metric-label">CPU</span>
                <span class="metric-value">{formatPercent(guest.cpu)}</span>
              </div>
              <div
                class="meter"
                role="progressbar"
                aria-label={`${guestDisplayName(guest)} CPU usage`}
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
                  {formatBytes(guest.mem)} / {formatBytes(guest.max_mem)}
                </span>
              </div>
              <div
                class="meter"
                role="progressbar"
                aria-label={`${guestDisplayName(guest)} memory usage`}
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
          </div>
        {/if}

        <footer class="guest-card-footer">
          <span class="uptime-label">Uptime {uptimeText}</span>
          {#if guest.tags.length > 0}
            <div class="tag-list" aria-label="Tags">
              {#each guest.tags as tag (tag)}
                <button
                  type="button"
                  class="tag-btn"
                  aria-pressed={activeTag === tag}
                  aria-label={activeTag === tag ? `Remove tag filter ${tag}` : `Filter by tag ${tag}`}
                  onclick={() => onToggleTag(tag)}
                >
                  <span class="tag-chip">{tag}</span>
                </button>
              {/each}
            </div>
          {/if}
        </footer>
      </article>
    {/each}
  </section>
{/if}
