<script lang="ts">
  import { formatBytes, formatPercent, formatUptime } from '../lib/format.ts';
  import { buildGuestPath, buildProxmoxGuestUrl } from '../lib/routes.ts';
  import type { GuestStatus, GuestSummary, PowerAction } from '../lib/types.ts';

  interface Props {
    guests: GuestSummary[];
    totalCount: number;
    loading: boolean;
    hasFilters: boolean;
    activeTag: string;
    showNode?: boolean;
    readOnly?: boolean;
    proxmoxUrl?: string;
    selectedIds: Set<string>;
    onToggleSelect: (id: string) => void;
    onPowerAction: (guest: GuestSummary, action: PowerAction) => void;
    onOpenDetail: (guest: GuestSummary) => void;
    onToggleTag: (tag: string) => void;
    onClearFilters: () => void;
  }

  interface SecondaryAction {
    action: PowerAction;
    label: string;
    danger: boolean;
  }

  let {
    guests,
    totalCount,
    loading,
    hasFilters,
    activeTag,
    showNode = true,
    readOnly = false,
    proxmoxUrl,
    selectedIds,
    onToggleSelect,
    onPowerAction,
    onOpenDetail,
    onToggleTag,
    onClearFilters,
  }: Props = $props();

  let openMenuKey = $state<string | null>(null);
  let lastTrigger: HTMLButtonElement | null = null;

  function guestKey(guest: GuestSummary): string {
    return guest.id || `${guest.type}/${guest.vmid}`;
  }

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

  function isTransient(status: GuestStatus): boolean {
    return status === 'starting' || status === 'stopping';
  }

  function isActionDisabled(guest: GuestSummary): boolean {
    return readOnly || guest.template || isTransient(guest.status);
  }

  function primaryActionFor(guest: GuestSummary): {
    action: PowerAction;
    label: string;
    kind: 'primary' | 'secondary';
  } {
    if (guest.status === 'starting') {
      return { action: 'start', label: 'Starting...', kind: 'secondary' };
    }
    if (guest.status === 'stopping') {
      return { action: 'shutdown', label: 'Stopping...', kind: 'secondary' };
    }
    if (guest.status === 'running') {
      return { action: 'shutdown', label: 'Shutdown', kind: 'secondary' };
    }
    return { action: 'start', label: 'Start', kind: 'primary' };
  }

  function secondaryActionsFor(guest: GuestSummary): SecondaryAction[] {
    if (readOnly || guest.template || isTransient(guest.status)) {
      return [];
    }
    if (guest.status === 'running') {
      return [
        { action: 'reboot', label: 'Reboot', danger: false },
        { action: 'stop', label: 'Force Stop', danger: true },
      ];
    }
    if (guest.status === 'paused') {
      return [{ action: 'stop', label: 'Force Stop', danger: true }];
    }
    if (guest.status === 'unknown') {
      return [
        { action: 'shutdown', label: 'Shutdown', danger: false },
        { action: 'reboot', label: 'Reboot', danger: false },
        { action: 'stop', label: 'Force Stop', danger: true },
      ];
    }
    return [];
  }

  function toggleMenu(key: string, trigger: HTMLButtonElement): void {
    if (openMenuKey === key) {
      openMenuKey = null;
      lastTrigger = null;
      return;
    }
    openMenuKey = key;
    lastTrigger = trigger;
  }

  function handleMenuAction(guest: GuestSummary, action: PowerAction): void {
    openMenuKey = null;
    lastTrigger = null;
    onPowerAction(guest, action);
  }

  function handleMenuDetail(guest: GuestSummary): void {
    openMenuKey = null;
    lastTrigger = null;
    onOpenDetail(guest);
  }

  function closeMenuOnly(): void {
    openMenuKey = null;
    lastTrigger = null;
  }

  function handleWindowKeydown(event: KeyboardEvent): void {
    if (openMenuKey !== null && event.key === 'Escape') {
      event.preventDefault();
      openMenuKey = null;
      if (lastTrigger && lastTrigger.isConnected) {
        lastTrigger.focus();
      }
      lastTrigger = null;
    }
  }

  function handleWindowPointerDown(event: PointerEvent): void {
    if (openMenuKey === null) {
      return;
    }
    const target = event.target;
    if (target instanceof Element && target.closest('.action-menu-wrap[data-open="true"]')) {
      return;
    }
    openMenuKey = null;
    lastTrigger = null;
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

<svelte:window onkeydown={handleWindowKeydown} onpointerdown={handleWindowPointerDown} />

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
    {#each guests as guest (guestKey(guest))}
      {@const key = guestKey(guest)}
      {@const displayName = guestDisplayName(guest)}
      {@const tone = statusTone(guest.status)}
      {@const cpuPct = clampPercent(guest.cpu)}
      {@const memRatio = safeRatio(guest.mem, guest.max_mem)}
      {@const memPct = clampPercent(memRatio)}
      {@const uptimeText = formatUptime(guest.uptime, guest.status)}
      {@const primary = primaryActionFor(guest)}
      {@const secondary = secondaryActionsFor(guest)}
      {@const disabled = isActionDisabled(guest)}
      {@const transient = isTransient(guest.status)}
      {@const extUrl = buildProxmoxGuestUrl(proxmoxUrl, guest.type, guest.vmid)}
      {@const selected = !guest.template && selectedIds.has(key)}
      {@const menuOpen = openMenuKey === key && !transient}
      <article class="guest-card" data-status={guest.status} data-selected={selected}>
        <header class="guest-card-top">
          <div class="guest-card-head-left">
            {#if !guest.template}
              <label class="select-check-label">
                <input
                  type="checkbox"
                  class="select-checkbox"
                  checked={selected}
                  disabled={readOnly}
                  aria-label={`Select ${displayName} (#${guest.vmid})`}
                  onchange={() => onToggleSelect(key)}
                />
              </label>
            {/if}

            <div class="guest-identity">
              <div class="guest-name-row">
                <h2 class="guest-name">
                  <a
                    class="guest-detail-link"
                    href={buildGuestPath(guest.node, guest.type, guest.vmid)}
                    onclick={(e) => {
                      if (!e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey) {
                        e.preventDefault();
                        onOpenDetail(guest);
                      }
                    }}
                  >
                    {displayName}
                  </a>
                </h2>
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
            {:else if guest.status === 'starting' || guest.status === 'stopping'}
              <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                <path
                  fill-rule="evenodd"
                  d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm.75-11.25a.75.75 0 0 0-1.5 0v3.5c0 .199.079.39.22.53l2.25 2.25a.75.75 0 1 0 1.06-1.06l-2.03-2.03V6.75Z"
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
                aria-label={`${displayName} CPU usage`}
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
                aria-label={`${displayName} memory usage`}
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
          <div class="guest-footer-meta">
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
          </div>

          <div class="guest-actions">
            {#if !guest.template}
              <button
                type="button"
                class={primary.kind === 'primary' ? 'btn-primary action-primary-btn' : 'btn-secondary action-primary-btn'}
                {disabled}
                aria-label={`${primary.label} ${displayName} (#${guest.vmid})`}
                onclick={() => onPowerAction(guest, primary.action)}
              >
                {#if primary.action === 'start' && !transient}
                  <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                    <path
                      d="M6.3 2.84A1.5 1.5 0 0 0 4 4.11v11.78a1.5 1.5 0 0 0 2.3 1.27l9.344-5.891a1.5 1.5 0 0 0 0-2.538L6.3 2.841Z"
                    />
                  </svg>
                {:else if primary.action === 'shutdown' && !transient}
                  <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                    <path
                      fill-rule="evenodd"
                      d="M10 2a.75.75 0 0 1 .75.75v6.5a.75.75 0 0 1-1.5 0v-6.5A.75.75 0 0 1 10 2ZM5.636 4.636a.75.75 0 0 1 0 1.06 6 6 0 1 0 8.728 0 .75.75 0 1 1 1.06-1.06 7.5 7.5 0 1 1-10.848 0 .75.75 0 0 1 1.06 0Z"
                      clip-rule="evenodd"
                    />
                  </svg>
                {:else}
                  <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                    <path
                      fill-rule="evenodd"
                      d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm.75-11.25a.75.75 0 0 0-1.5 0v3.5c0 .199.079.39.22.53l2.25 2.25a.75.75 0 1 0 1.06-1.06l-2.03-2.03V6.75Z"
                      clip-rule="evenodd"
                    />
                  </svg>
                {/if}
                <span>{primary.label}</span>
              </button>
            {/if}

            <div class="action-menu-wrap" data-open={menuOpen}>
              <button
                type="button"
                class="btn-secondary kebab-btn"
                disabled={transient}
                aria-haspopup="menu"
                aria-expanded={menuOpen}
                aria-label={`More actions for ${displayName} (#${guest.vmid})`}
                onclick={(e) => toggleMenu(key, e.currentTarget)}
              >
                <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                  <path
                    d="M10 3a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3ZM10 8.5a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3ZM11.5 15.5a1.5 1.5 0 1 0-3 0 1.5 1.5 0 0 0 3 0Z"
                  />
                </svg>
              </button>

              {#if menuOpen}
                <div class="action-menu" role="menu" aria-label={`Actions for ${displayName}`}>
                  <button
                    type="button"
                    role="menuitem"
                    class="action-menu-item"
                    onclick={() => handleMenuDetail(guest)}
                  >
                    Details
                  </button>
                  {#if extUrl}
                    <a
                      role="menuitem"
                      class="action-menu-item"
                      href={extUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      onclick={closeMenuOnly}
                    >
                      Open in Proxmox
                    </a>
                  {/if}
                  {#each secondary as item (item.action)}
                    <button
                      type="button"
                      role="menuitem"
                      class="action-menu-item"
                      data-danger={item.danger}
                      onclick={() => handleMenuAction(guest, item.action)}
                    >
                      {item.label}
                    </button>
                  {/each}
                </div>
              {/if}
            </div>
          </div>
        </footer>
      </article>
    {/each}
  </section>
{/if}
