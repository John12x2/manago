<script lang="ts">
  import { formatBytes, formatPercent, formatUptime } from '../lib/format.ts';
  import type { GuestStatus, GuestSummary, SortDir, SortField } from '../lib/types.ts';

  interface Props {
    guests: GuestSummary[];
    totalCount: number;
    loading: boolean;
    hasFilters: boolean;
    activeTag: string;
    showNode?: boolean;
    sort: SortField;
    dir: SortDir;
    onSort: (field: SortField) => void;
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
    sort,
    dir,
    onSort,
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

  function ariaSortFor(field: SortField): 'ascending' | 'descending' | 'none' {
    if (sort !== field) {
      return 'none';
    }
    return dir === 'asc' ? 'ascending' : 'descending';
  }
</script>

{#if loading}
  <div class="table-wrap" aria-busy="true">
    <span class="sr-only">Loading guests table...</span>
    <table class="guest-table" aria-label="Guests">
      <thead>
        <tr>
          <th scope="col">Status</th>
          <th scope="col">VMID</th>
          <th scope="col">Name</th>
          {#if showNode}
            <th scope="col">Node</th>
          {/if}
          <th scope="col">CPU %</th>
          <th scope="col">RAM</th>
          <th scope="col">Uptime</th>
        </tr>
      </thead>
      <tbody>
        {#each [0, 1, 2, 3, 4] as idx (idx)}
          <tr aria-hidden="true">
            <td><div class="skeleton skeleton-pill"></div></td>
            <td><div class="skeleton skeleton-cell-sm"></div></td>
            <td><div class="skeleton skeleton-line"></div></td>
            {#if showNode}
              <td><div class="skeleton skeleton-cell-sm"></div></td>
            {/if}
            <td><div class="skeleton skeleton-cell-sm"></div></td>
            <td><div class="skeleton skeleton-line"></div></td>
            <td><div class="skeleton skeleton-cell-sm"></div></td>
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
  <div class="table-wrap">
    <table class="guest-table" aria-label="Guests">
      <thead>
        <tr>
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
        </tr>
      </thead>
      <tbody>
        {#each guests as guest (guest.id || `${guest.type}-${guest.vmid}`)}
          {@const tone = statusTone(guest.status)}
          {@const uptimeText = formatUptime(guest.uptime, guest.status)}
          <tr>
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
                  <span class="table-guest-name">{guestDisplayName(guest)}</span>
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
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}
