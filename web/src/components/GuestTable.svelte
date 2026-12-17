<script lang="ts">
  import { formatBytes, formatPercent, formatUptime } from '../lib/format.ts';
  import { buildGuestPath, buildProxmoxGuestUrl } from '../lib/routes.ts';
  import type { GuestStatus, GuestSummary, PowerAction, SortDir, SortField } from '../lib/types.ts';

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
    sort: SortField;
    dir: SortDir;
    onSort: (field: SortField) => void;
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

  interface MenuPosition {
    key: string;
    top: number;
    right: number;
    openUp: boolean;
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
    sort,
    dir,
    onSort,
    onToggleSelect,
    onPowerAction,
    onOpenDetail,
    onToggleTag,
    onClearFilters,
  }: Props = $props();

  let openMenu = $state<MenuPosition | null>(null);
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

  function closeMenu(restoreFocus = false): void {
    openMenu = null;
    if (restoreFocus && lastTrigger && lastTrigger.isConnected) {
      lastTrigger.focus();
    }
    lastTrigger = null;
  }

  function toggleMenu(key: string, trigger: HTMLButtonElement): void {
    if (openMenu?.key === key) {
      closeMenu(false);
      return;
    }
    const rect = trigger.getBoundingClientRect();
    const spaceBelow = window.innerHeight - rect.bottom;
    const openUp = spaceBelow < 140 && rect.top > 140;
    openMenu = {
      key,
      top: openUp ? rect.top - 4 : rect.bottom + 4,
      right: Math.max(8, window.innerWidth - rect.right),
      openUp,
    };
    lastTrigger = trigger;
  }

  function handleMenuAction(guest: GuestSummary, action: PowerAction): void {
    closeMenu(false);
    onPowerAction(guest, action);
  }

  function handleMenuDetail(guest: GuestSummary): void {
    closeMenu(false);
    onOpenDetail(guest);
  }

  function handleWindowKeydown(event: KeyboardEvent): void {
    if (openMenu !== null && event.key === 'Escape') {
      event.preventDefault();
      closeMenu(true);
    }
  }

  function handleWindowPointerDown(event: PointerEvent): void {
    if (openMenu === null) {
      return;
    }
    const target = event.target;
    if (target instanceof Element && target.closest('.action-menu-wrap[data-open="true"]')) {
      return;
    }
    closeMenu(false);
  }

  function handleScrollOrResize(): void {
    if (openMenu !== null) {
      closeMenu(false);
    }
  }

  function ariaSortFor(field: SortField): 'ascending' | 'descending' | 'none' {
    if (sort !== field) {
      return 'none';
    }
    return dir === 'asc' ? 'ascending' : 'descending';
  }
</script>

<svelte:window
  onkeydown={handleWindowKeydown}
  onpointerdown={handleWindowPointerDown}
  onscroll={handleScrollOrResize}
  onresize={handleScrollOrResize}
/>

{#if loading}
  <div class="table-wrap" aria-busy="true">
    <span class="sr-only">Loading guests table...</span>
    <table class="guest-table" aria-label="Guests">
      <thead>
        <tr>
          <th scope="col" class="col-select"><span class="sr-only">Select</span></th>
          <th scope="col">Status</th>
          <th scope="col">VMID</th>
          <th scope="col">Name</th>
          {#if showNode}
            <th scope="col">Node</th>
          {/if}
          <th scope="col">CPU %</th>
          <th scope="col">RAM</th>
          <th scope="col">Uptime</th>
          <th scope="col" class="col-actions">Actions</th>
        </tr>
      </thead>
      <tbody>
        {#each [0, 1, 2, 3, 4] as idx (idx)}
          <tr aria-hidden="true">
            <td><div class="skeleton skeleton-check"></div></td>
            <td><div class="skeleton skeleton-pill"></div></td>
            <td><div class="skeleton skeleton-cell-sm"></div></td>
            <td><div class="skeleton skeleton-line"></div></td>
            {#if showNode}
              <td><div class="skeleton skeleton-cell-sm"></div></td>
            {/if}
            <td><div class="skeleton skeleton-cell-sm"></div></td>
            <td><div class="skeleton skeleton-line"></div></td>
            <td><div class="skeleton skeleton-cell-sm"></div></td>
            <td><div class="skeleton skeleton-pill"></div></td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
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
  <div class="table-wrap" onscroll={handleScrollOrResize}>
    <table class="guest-table" aria-label="Guests">
      <thead>
        <tr>
          <th scope="col" class="col-select"><span class="sr-only">Select</span></th>
          <th scope="col">Status</th>
          <th scope="col" aria-sort={ariaSortFor('vmid')}>
            <button type="button" class="sort-header-btn" onclick={() => onSort('vmid')}>
              <span>VMID</span>
              {#if sort === 'vmid'}
                <span class="sort-indicator" aria-hidden="true">
                  {dir === 'asc' ? '▲' : '▼'}
                </span>
              {/if}
            </button>
          </th>
          <th scope="col" aria-sort={ariaSortFor('name')}>
            <button type="button" class="sort-header-btn" onclick={() => onSort('name')}>
              <span>Name</span>
              {#if sort === 'name'}
                <span class="sort-indicator" aria-hidden="true">
                  {dir === 'asc' ? '▲' : '▼'}
                </span>
              {/if}
            </button>
          </th>
          {#if showNode}
            <th scope="col">Node</th>
          {/if}
          <th scope="col" aria-sort={ariaSortFor('cpu')}>
            <button type="button" class="sort-header-btn" onclick={() => onSort('cpu')}>
              <span>CPU %</span>
              {#if sort === 'cpu'}
                <span class="sort-indicator" aria-hidden="true">
                  {dir === 'asc' ? '▲' : '▼'}
                </span>
              {/if}
            </button>
          </th>
          <th scope="col" aria-sort={ariaSortFor('ram')}>
            <button type="button" class="sort-header-btn" onclick={() => onSort('ram')}>
              <span>RAM</span>
              {#if sort === 'ram'}
                <span class="sort-indicator" aria-hidden="true">
                  {dir === 'asc' ? '▲' : '▼'}
                </span>
              {/if}
            </button>
          </th>
          <th scope="col">Uptime</th>
          <th scope="col" class="col-actions">Actions</th>
        </tr>
      </thead>
      <tbody>
        {#each guests as guest (guestKey(guest))}
          {@const key = guestKey(guest)}
          {@const displayName = guestDisplayName(guest)}
          {@const tone = statusTone(guest.status)}
          {@const uptimeText = formatUptime(guest.uptime, guest.status)}
          {@const primary = primaryActionFor(guest)}
          {@const secondary = secondaryActionsFor(guest)}
          {@const disabled = isActionDisabled(guest)}
          {@const transient = isTransient(guest.status)}
          {@const extUrl = buildProxmoxGuestUrl(proxmoxUrl, guest.type, guest.vmid)}
          {@const selected = !guest.template && selectedIds.has(key)}
          {@const menuOpen = openMenu?.key === key && !transient}
          <tr data-selected={selected}>
            <td class="col-select">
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
            </td>
            <td>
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
            </td>
            <td class="mono-cell">#{guest.vmid}</td>
            <td>
              <div class="table-name-cell">
                <div class="table-name-top">
                  <a
                    class="guest-detail-link table-guest-name"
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
                  <span class="type-badge" data-type={guest.type}>
                    {guestTypeLabel(guest.type)}
                  </span>
                  {#if guest.template}
                    <span class="template-badge">Template</span>
                  {/if}
                </div>
                {#if guest.tags.length > 0}
                  <div class="tag-list" aria-label="Tags">
                    {#each guest.tags as tag (tag)}
                      <button
                        type="button"
                        class="tag-btn"
                        aria-pressed={activeTag === tag}
                        aria-label={activeTag === tag
                          ? `Remove tag filter ${tag}`
                          : `Filter by tag ${tag}`}
                        onclick={() => onToggleTag(tag)}
                      >
                        <span class="tag-chip">{tag}</span>
                      </button>
                    {/each}
                  </div>
                {/if}
              </div>
            </td>
            {#if showNode}
              <td class="mono-cell">{guest.node}</td>
            {/if}
            <td class="mono-cell">{formatPercent(guest.cpu)}</td>
            <td class="mono-cell">
              {formatBytes(guest.mem)} / {formatBytes(guest.max_mem)}
            </td>
            <td class="mono-cell">{uptimeText}</td>
            <td class="col-actions">
              <div class="table-actions">
                {#if !guest.template}
                  <button
                    type="button"
                    class={primary.kind === 'primary'
                      ? 'btn-primary action-primary-btn'
                      : 'btn-secondary action-primary-btn'}
                    {disabled}
                    aria-label={`${primary.label} ${displayName} (#${guest.vmid})`}
                    onclick={() => onPowerAction(guest, primary.action)}
                  >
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

                  {#if menuOpen && openMenu}
                    <div
                      class="action-menu action-menu-fixed"
                      role="menu"
                      aria-label={`Actions for ${displayName}`}
                      style:top={`${openMenu.top}px`}
                      style:right={`${openMenu.right}px`}
                      data-open-up={openMenu.openUp}
                    >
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
                          onclick={() => closeMenu(false)}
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
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}
