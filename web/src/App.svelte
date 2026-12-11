<script lang="ts">
  import { onMount } from 'svelte';
  import FilterBar from './components/FilterBar.svelte';
  import GuestCards from './components/GuestCards.svelte';
  import GuestTable from './components/GuestTable.svelte';
  import NodeSummaryStrip from './components/NodeSummaryStrip.svelte';
  import {
    collectTags,
    filterAndSortGuests,
    formatRelativeTime,
    hasActiveFilters,
    parseFilterState,
    serializeFilterState,
  } from './lib/format.ts';
  import { connectEvents } from './lib/sse.ts';
  import { applyTheme, getStoredTheme } from './lib/theme.ts';
  import type { FilterState, Snapshot, SortField, StreamState, ThemeMode } from './lib/types.ts';

  const THEME_OPTIONS: ReadonlyArray<{ value: ThemeMode; label: string }> = [
    { value: 'system', label: 'System' },
    { value: 'light', label: 'Light' },
    { value: 'dark', label: 'Dark' },
  ];

  let snapshot = $state<Snapshot | null>(null);
  let streamState = $state<StreamState>('connecting');
  let theme = $state<ThemeMode>(getStoredTheme());
  let filterState = $state<FilterState>(
    parseFilterState(typeof window !== 'undefined' ? window.location.search : ''),
  );
  let nowMs = $state<number>(Date.now());

  let hasReceivedInitial = $derived(snapshot !== null);
  let showAlertBanner = $derived(
    hasReceivedInitial && snapshot !== null && !snapshot.connected,
  );
  let nodes = $derived(snapshot?.nodes ?? []);
  let allGuests = $derived(snapshot?.guests ?? []);
  let runningCount = $derived(allGuests.filter((g) => g.status === 'running').length);
  let totalCount = $derived(allGuests.length);
  let availableTags = $derived(collectTags(allGuests));
  let filteredGuests = $derived(filterAndSortGuests(allGuests, filterState));
  let activeFilters = $derived(hasActiveFilters(filterState));

  function updateFilterState(next: FilterState): void {
    filterState = next;
    if (typeof window !== 'undefined') {
      const target = serializeFilterState(next) || window.location.pathname;
      window.history.replaceState(null, '', target);
    }
  }

  function handleToggleTag(tag: string): void {
    updateFilterState({
      ...filterState,
      tag: filterState.tag === tag ? '' : tag,
    });
  }

  function handleClearFilters(): void {
    updateFilterState({
      ...filterState,
      q: '',
      type: 'all',
      status: 'all',
      tag: '',
    });
  }

  function handleTableSort(field: SortField): void {
    const nextDir =
      filterState.sort === field ? (filterState.dir === 'asc' ? 'desc' : 'asc') : 'asc';
    updateFilterState({
      ...filterState,
      sort: field,
      dir: nextDir,
    });
  }

  function handleThemeChange(mode: ThemeMode): void {
    theme = mode;
    applyTheme(mode);
  }

  function formatLocalTimestamp(iso: string): string {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) {
      return iso;
    }
    return date.toLocaleString();
  }

  function streamLabel(state: StreamState): string {
    switch (state) {
      case 'live':
        return 'Live';
      case 'connecting':
        return 'Connecting';
      case 'reconnecting':
        return 'Reconnecting';
    }
  }

  $effect(() => {
    applyTheme(theme);
  });

  // Lightweight local clock only while disconnected so the relative update timestamp stays fresh.
  $effect(() => {
    if (!showAlertBanner || !snapshot?.last_updated) {
      return;
    }
    nowMs = Date.now();
    const timer = window.setInterval(() => {
      nowMs = Date.now();
    }, 10_000);
    return () => {
      window.clearInterval(timer);
    };
  });

  onMount(() => {
    const handlePopState = (): void => {
      filterState = parseFilterState(window.location.search);
    };

    window.addEventListener('popstate', handlePopState);
    const disconnect = connectEvents(
      (snap) => {
        snapshot = snap;
        nowMs = Date.now();
      },
      (state) => {
        streamState = state;
      },
    );

    return () => {
      window.removeEventListener('popstate', handlePopState);
      disconnect();
    };
  });
</script>

<div class="app-shell">
  <header class="topbar">
    <div class="topbar-brand">
      <div class="brand-row">
        <svg class="brand-emblem" width="20" height="20" viewBox="0 0 20 20" fill="none" aria-hidden="true">
          <rect x="2.5" y="3" width="15" height="3.75" rx="1.25" fill="currentColor" />
          <rect x="2.5" y="8.125" width="15" height="3.75" rx="1.25" fill="currentColor" fill-opacity="0.72" />
          <rect x="2.5" y="13.25" width="15" height="3.75" rx="1.25" fill="currentColor" fill-opacity="0.42" />
        </svg>
        <h1 class="app-title">LabDeck</h1>
        {#if snapshot?.read_only}
          <span class="badge badge-readonly">Read-only</span>
        {/if}
      </div>
      {#if hasReceivedInitial}
        <p class="guest-summary" aria-live="polite">
          {runningCount} running · {totalCount} total
        </p>
      {:else}
        <div class="skeleton skeleton-summary" aria-hidden="true"></div>
      {/if}
    </div>

    <div class="topbar-controls">
      <span class="stream-badge" data-stream={streamState} role="status" aria-live="polite">
        {#if streamState === 'live'}
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
            <path
              fill-rule="evenodd"
              d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm3.707-9.293a1 1 0 0 0-1.414-1.414L9 10.586 7.707 9.293a1 1 0 0 0-1.414 1.414l2 2a1 1 0 0 0 1.414 0l4-4Z"
              clip-rule="evenodd"
            />
          </svg>
        {:else if streamState === 'connecting'}
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
            <path
              fill-rule="evenodd"
              d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm.75-11.25a.75.75 0 0 0-1.5 0v3.5c0 .199.079.39.22.53l2.25 2.25a.75.75 0 1 0 1.06-1.06l-2.03-2.03V6.75Z"
              clip-rule="evenodd"
            />
          </svg>
        {:else}
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
            <path
              fill-rule="evenodd"
              d="M15.312 11.424a5.5 5.5 0 0 1-9.201 2.466l-.312-.311h2.433a.75.75 0 0 0 0-1.5H3.989a.75.75 0 0 0-.75.75v4.242a.75.75 0 0 0 1.5 0v-2.43l.31.31a7 7 0 0 0 11.712-3.138.75.75 0 0 0-1.449-.39Zm1.23-3.723a.75.75 0 0 0 .219-.53V2.929a.75.75 0 0 0-1.5 0V5.36l-.31-.31A7 7 0 0 0 3.239 8.188a.75.75 0 1 0 1.448.389A5.5 5.5 0 0 1 13.89 6.11l.311.31h-2.432a.75.75 0 0 0 0 1.5h4.243a.75.75 0 0 0 .53-.219Z"
              clip-rule="evenodd"
            />
          </svg>
        {/if}
        <span>{streamLabel(streamState)}</span>
      </span>

      <div class="segmented" role="group" aria-label="Theme">
        {#each THEME_OPTIONS as opt (opt.value)}
          <button
            type="button"
            class="seg-btn"
            aria-pressed={theme === opt.value}
            onclick={() => handleThemeChange(opt.value)}
          >
            {opt.label}
          </button>
        {/each}
      </div>
    </div>
  </header>

  <main class="dashboard-main">
    {#if showAlertBanner && snapshot}
      <div class="alert-banner" role="alert">
        <svg class="alert-icon" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
          <path
            fill-rule="evenodd"
            d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495ZM10 5a.75.75 0 0 1 .75.75v3.5a.75.75 0 0 1-1.5 0v-3.5A.75.75 0 0 1 10 5Zm0 9a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z"
            clip-rule="evenodd"
          />
        </svg>
        <div class="alert-content">
          <p class="alert-title">
            {snapshot.error || 'Proxmox VE connection unavailable'}
          </p>
          {#if snapshot.last_updated}
            <p class="alert-meta">
              Last successful update: {formatRelativeTime(snapshot.last_updated, nowMs)}
              ({formatLocalTimestamp(snapshot.last_updated)})
            </p>
          {/if}
        </div>
      </div>
    {/if}

    <NodeSummaryStrip {nodes} loading={!hasReceivedInitial} />

    <FilterBar
      {filterState}
      {availableTags}
      filteredCount={filteredGuests.length}
      {totalCount}
      onChange={updateFilterState}
      onClear={handleClearFilters}
    />

    {#if filterState.view === 'table'}
      <GuestTable
        guests={filteredGuests}
        {totalCount}
        loading={!hasReceivedInitial}
        hasFilters={activeFilters}
        activeTag={filterState.tag}
        showNode={nodes.length > 1}
        sort={filterState.sort}
        dir={filterState.dir}
        onSort={handleTableSort}
        onToggleTag={handleToggleTag}
        onClearFilters={handleClearFilters}
      />
    {:else}
      <GuestCards
        guests={filteredGuests}
        {totalCount}
        loading={!hasReceivedInitial}
        hasFilters={activeFilters}
        activeTag={filterState.tag}
        showNode={nodes.length > 1}
        onToggleTag={handleToggleTag}
        onClearFilters={handleClearFilters}
      />
    {/if}
  </main>
</div>
