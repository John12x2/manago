<script lang="ts">
  import { hasActiveFilters } from '../lib/format.ts';
  import type {
    FilterState,
    GuestTypeFilter,
    SortField,
    StatusFilter,
    ViewMode,
  } from '../lib/types.ts';

  interface Props {
    filterState: FilterState;
    availableTags: string[];
    filteredCount: number;
    totalCount: number;
    readOnly?: boolean;
    selectableCount?: number;
    allSelected?: boolean;
    onToggleSelectAll?: () => void;
    onChange: (next: FilterState) => void;
    onClear: () => void;
  }

  let {
    filterState,
    availableTags,
    filteredCount,
    totalCount,
    readOnly = false,
    selectableCount = 0,
    allSelected = false,
    onToggleSelectAll,
    onChange,
    onClear,
  }: Props = $props();

  const TYPE_OPTIONS: ReadonlyArray<{ value: GuestTypeFilter; label: string }> = [
    { value: 'all', label: 'All' },
    { value: 'qemu', label: 'VM' },
    { value: 'lxc', label: 'LXC' },
  ];

  const STATUS_OPTIONS: ReadonlyArray<{ value: StatusFilter; label: string }> = [
    { value: 'all', label: 'All' },
    { value: 'running', label: 'Running' },
    { value: 'stopped', label: 'Stopped' },
    { value: 'paused', label: 'Paused' },
  ];

  const SORT_OPTIONS: ReadonlyArray<{ value: SortField; label: string }> = [
    { value: 'vmid', label: 'VMID' },
    { value: 'name', label: 'Name' },
    { value: 'cpu', label: 'CPU' },
    { value: 'ram', label: 'RAM' },
  ];

  let activeFilters = $derived(hasActiveFilters(filterState));
  let tagOptions = $derived(
    filterState.tag !== '' && !availableTags.includes(filterState.tag)
      ? [filterState.tag, ...availableTags]
      : availableTags,
  );

  function update<K extends keyof FilterState>(key: K, value: FilterState[K]): void {
    onChange({ ...filterState, [key]: value });
  }

  function toggleDir(): void {
    update('dir', filterState.dir === 'asc' ? 'desc' : 'asc');
  }

  function setView(view: ViewMode): void {
    update('view', view);
  }
</script>

<section class="filter-bar" aria-label="Filter and sort guests">
  <div class="filter-row-primary">
    <div class="search-field">
      <svg class="search-icon" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
        <path
          fill-rule="evenodd"
          d="M9 3.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11ZM2 9a7 7 0 1 1 12.452 4.391l3.328 3.329a.75.75 0 1 1-1.06 1.06l-3.329-3.328A7 7 0 0 1 2 9Z"
          clip-rule="evenodd"
        />
      </svg>
      <input
        id="guest-search-input"
        type="search"
        class="control-input search-input"
        aria-label="Search guests"
        aria-keyshortcuts="/"
        placeholder="Search name, VMID, node, or tag..."
        value={filterState.q}
        oninput={(e) => update('q', e.currentTarget.value)}
      />
      {#if filterState.q === ''}
        <kbd class="search-kbd" aria-hidden="true">/</kbd>
      {/if}
    </div>

    <div class="filter-controls-right">
      <div class="segmented" role="group" aria-label="View mode">
        <button
          type="button"
          class="seg-btn"
          aria-pressed={filterState.view === 'cards'}
          onclick={() => setView('cards')}
        >
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
            <path
              fill-rule="evenodd"
              d="M4.25 2A2.25 2.25 0 0 0 2 4.25v2.5A2.25 2.25 0 0 0 4.25 9h2.5A2.25 2.25 0 0 0 9 6.75v-2.5A2.25 2.25 0 0 0 6.75 2h-2.5Zm0 9A2.25 2.25 0 0 0 2 13.25v2.5A2.25 2.25 0 0 0 4.25 18h2.5A2.25 2.25 0 0 0 9 15.75v-2.5A2.25 2.25 0 0 0 6.75 11h-2.5Zm9-9A2.25 2.25 0 0 0 11 4.25v2.5A2.25 2.25 0 0 0 13.25 9h2.5A2.25 2.25 0 0 0 18 6.75v-2.5A2.25 2.25 0 0 0 15.75 2h-2.5Zm0 9A2.25 2.25 0 0 0 11 13.25v2.5A2.25 2.25 0 0 0 13.25 18h2.5A2.25 2.25 0 0 0 18 15.75v-2.5A2.25 2.25 0 0 0 15.75 11h-2.5Z"
              clip-rule="evenodd"
            />
          </svg>
          <span>Cards</span>
        </button>
        <button
          type="button"
          class="seg-btn"
          aria-pressed={filterState.view === 'table'}
          onclick={() => setView('table')}
        >
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
            <path
              fill-rule="evenodd"
              d="M2 4.75A.75.75 0 0 1 2.75 4h14.5a.75.75 0 0 1 0 1.5H2.75A.75.75 0 0 1 2 4.75Zm0 5A.75.75 0 0 1 2.75 9h14.5a.75.75 0 0 1 0 1.5H2.75A.75.75 0 0 1 2 9.75Zm0 5a.75.75 0 0 1 .75-.75h14.5a.75.75 0 0 1 0 1.5H2.75a.75.75 0 0 1-.75-.75Z"
              clip-rule="evenodd"
            />
          </svg>
          <span>Table</span>
        </button>
      </div>
    </div>
  </div>

  <div class="filter-row-secondary">
    <div class="segmented" role="group" aria-label="Filter by type">
      {#each TYPE_OPTIONS as opt (opt.value)}
        <button
          type="button"
          class="seg-btn"
          aria-pressed={filterState.type === opt.value}
          onclick={() => update('type', opt.value)}
        >
          {opt.label}
        </button>
      {/each}
    </div>

    <div class="segmented" role="group" aria-label="Filter by status">
      {#each STATUS_OPTIONS as opt (opt.value)}
        <button
          type="button"
          class="seg-btn"
          aria-pressed={filterState.status === opt.value}
          onclick={() => update('status', opt.value)}
        >
          {opt.label}
        </button>
      {/each}
    </div>

    <div class="filter-select-group">
      <select
        class="control-select"
        aria-label="Filter by tag"
        value={filterState.tag}
        onchange={(e) => update('tag', e.currentTarget.value)}
      >
        <option value="">All tags</option>
        {#each tagOptions as tag (tag)}
          <option value={tag}>{tag}</option>
        {/each}
      </select>

      <div class="sort-group">
        <select
          class="control-select"
          aria-label="Sort by"
          value={filterState.sort}
          onchange={(e) => update('sort', e.currentTarget.value as SortField)}
        >
          {#each SORT_OPTIONS as opt (opt.value)}
            <option value={opt.value}>Sort: {opt.label}</option>
          {/each}
        </select>

        <button
          type="button"
          class="btn-secondary sort-dir-btn"
          aria-label={filterState.dir === 'asc'
            ? 'Sort direction: ascending. Switch to descending'
            : 'Sort direction: descending. Switch to ascending'}
          aria-pressed={filterState.dir === 'desc'}
          onclick={toggleDir}
        >
          {#if filterState.dir === 'asc'}
            <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
              <path
                fill-rule="evenodd"
                d="M10 17a.75.75 0 0 1-.75-.75V5.612L5.29 9.77a.75.75 0 0 1-1.08-1.04l5.25-5.5a.75.75 0 0 1 1.08 0l5.25 5.5a.75.75 0 1 1-1.08 1.04l-3.96-4.158V16.25A.75.75 0 0 1 10 17Z"
                clip-rule="evenodd"
              />
            </svg>
            <span>Asc</span>
          {:else}
            <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
              <path
                fill-rule="evenodd"
                d="M10 3a.75.75 0 0 1 .75.75v10.638l3.96-4.158a.75.75 0 1 1 1.08 1.04l-5.25 5.5a.75.75 0 0 1-1.08 0l-5.25-5.5a.75.75 0 1 1 1.08-1.04l3.96 4.158V3.75A.75.75 0 0 1 10 3Z"
                clip-rule="evenodd"
              />
            </svg>
            <span>Desc</span>
          {/if}
        </button>
      </div>
    </div>
  </div>

  <div class="filter-meta-row">
    <p class="results-count" aria-live="polite">
      Showing {filteredCount} of {totalCount} guests
    </p>
    <div class="filter-meta-actions">
      {#if !readOnly && selectableCount > 0 && onToggleSelectAll}
        <button type="button" class="btn-ghost meta-action-btn" onclick={onToggleSelectAll}>
          {allSelected ? 'Deselect all' : `Select all (${selectableCount})`}
        </button>
      {/if}
      {#if activeFilters}
        <button type="button" class="btn-ghost clear-btn" onclick={onClear}>
          Clear filters
        </button>
      {/if}
    </div>
  </div>
</section>
