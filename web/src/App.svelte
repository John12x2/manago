<script lang="ts">
  import { onMount, tick } from 'svelte';
  import BulkActionBar from './components/BulkActionBar.svelte';
  import CommandPalette from './components/CommandPalette.svelte';
  import ConfirmDialog from './components/ConfirmDialog.svelte';
  import FilterBar from './components/FilterBar.svelte';
  import GuestCards from './components/GuestCards.svelte';
  import GuestDetail from './components/GuestDetail.svelte';
  import GuestTable from './components/GuestTable.svelte';
  import LoginView from './components/LoginView.svelte';
  import NodeSummaryStrip from './components/NodeSummaryStrip.svelte';
  import SettingsView from './components/SettingsView.svelte';
  import ShortcutsHelp from './components/ShortcutsHelp.svelte';
  import TasksDrawer from './components/TasksDrawer.svelte';
  import ToastStack from './components/ToastStack.svelte';
  import {
    ApiError,
    fetchAuthMe,
    logout,
    setCsrfToken,
    setUnauthorizedHandler,
    triggerBulkPower,
    triggerPowerAction,
  } from './lib/api.ts';
  import {
    actionRequiresConfirmation,
    collectTags,
    filterAndSortGuests,
    formatActionLabel,
    formatRelativeTime,
    hasActiveFilters,
    parseFilterState,
    serializeFilterState,
  } from './lib/format.ts';
  import {
    buildGuestPath,
    buildSettingsPath,
    parseAppRoute,
    type AppRoute,
  } from './lib/routes.ts';
  import { connectEvents } from './lib/sse.ts';
  import { isEditableTarget } from './lib/focus.ts';
  import type { CommandAction } from './lib/commands.ts';
  import { applyTheme, getStoredTheme } from './lib/theme.ts';
  import type {
    AuthSession,
    BulkPowerTarget,
    FilterState,
    GuestDetailTab,
    GuestSummary,
    PowerAction,
    Snapshot,
    SortField,
    StreamState,
    ThemeMode,
    ToastItem,
  } from './lib/types.ts';

  interface PendingConfirmation {
    action?: PowerAction;
    guests?: GuestSummary[];
    onConfirmAction?: () => void;
    title: string;
    description: string;
    targets: string[];
    confirmLabel: string;
    tone: 'primary' | 'warn' | 'danger';
  }

  interface OptimisticMeta {
    action: PowerAction;
    startedAt: number;
    sawTransition: boolean;
  }

  const THEME_OPTIONS: ReadonlyArray<{ value: ThemeMode; label: string }> = [
    { value: 'system', label: 'System' },
    { value: 'light', label: 'Light' },
    { value: 'dark', label: 'Dark' },
  ];

  const TOAST_AUTO_DISMISS_MS = 7000;

  const initialRoute: AppRoute =
    typeof window !== 'undefined'
      ? parseAppRoute(window.location.pathname, window.location.search)
      : { kind: 'dashboard' };
  const initialFilterState = parseFilterState(
    typeof window !== 'undefined' && initialRoute.kind === 'dashboard'
      ? window.location.search
      : '',
  );

  let authState = $state<'checking' | 'unauthenticated' | 'authenticated'>('checking');
  let authSession = $state<AuthSession | null>(null);
  let authNotice = $state<string | null>(null);
  let signingOut = $state(false);

  let snapshot = $state<Snapshot | null>(null);
  let streamState = $state<StreamState>('connecting');
  let theme = $state<ThemeMode>(getStoredTheme());
  let route = $state<AppRoute>(initialRoute);
  let filterState = $state<FilterState>(initialFilterState);
  let lastDashboardSearch = $state<string>(
    initialRoute.kind === 'dashboard' ? serializeFilterState(initialFilterState) : '',
  );
  let nowMs = $state<number>(Date.now());

  let optimisticStatus = $state<Record<string, 'starting' | 'stopping'>>({});
  let selectedIds = $state<Set<string>>(new Set());
  let toasts = $state<ToastItem[]>([]);
  let pendingConfirm = $state<PendingConfirmation | null>(null);
  let drawerOpen = $state(false);
  let drawerTarget = $state<{ node: string; upid: string } | null>(null);
  let drawerRunningCount = $state(0);
  let paletteOpen = $state(false);
  let shortcutsOpen = $state(false);

  const optimisticMeta = new Map<string, OptimisticMeta>();
  const toastTimers = new Map<string, number>();
  let toastSeq = 0;
  let pendingPrefixG = false;
  let prefixGTimer: number | null = null;

  let hasReceivedInitial = $derived(snapshot !== null);
  let showAlertBanner = $derived(
    hasReceivedInitial && snapshot !== null && !snapshot.connected,
  );
  let readOnly = $derived(snapshot?.read_only ?? authSession?.read_only ?? false);
  let nodes = $derived(snapshot?.nodes ?? []);
  let allGuests = $derived(snapshot?.guests ?? []);
  let runningCount = $derived(allGuests.filter((g) => g.status === 'running').length);
  let totalCount = $derived(allGuests.length);
  let availableTags = $derived(collectTags(allGuests));
  let sortedFilteredGuests = $derived(filterAndSortGuests(allGuests, filterState));
  let filteredGuests = $derived(
    sortedFilteredGuests.map((guest) => {
      const override = optimisticStatus[guestKey(guest)];
      return override ? { ...guest, status: override } : guest;
    }),
  );
  let activeFilters = $derived(hasActiveFilters(filterState));

  let selectableFilteredKeys = $derived(
    filteredGuests.filter((g) => !g.template).map((g) => guestKey(g)),
  );
  let allVisibleSelected = $derived(
    selectableFilteredKeys.length > 0 &&
      selectableFilteredKeys.every((key) => selectedIds.has(key)),
  );
  let activeTasksCount = $derived(
    Math.max(drawerOpen ? drawerRunningCount : 0, Object.keys(optimisticStatus).length),
  );
  let activeLiveGuest = $derived.by(() => {
    if (route.kind !== 'guest') {
      return null;
    }
    const currentRoute = route;
    const match = allGuests.find(
      (g) =>
        g.node === currentRoute.node &&
        g.type === currentRoute.type &&
        g.vmid === currentRoute.vmid,
    );
    if (!match) {
      return null;
    }
    const override = optimisticStatus[guestKey(match)];
    return override ? { ...match, status: override } : match;
  });

  function guestKey(guest: GuestSummary): string {
    return guest.id || `${guest.type}/${guest.vmid}`;
  }

  function guestLabel(guest: GuestSummary): string {
    const trimmed = guest.name.trim();
    const base = trimmed || `${guest.type === 'lxc' ? 'LXC' : 'VM'} ${guest.vmid}`;
    return `${base} (#${guest.vmid})`;
  }

  function setOptimistic(guests: GuestSummary[], action: PowerAction): void {
    const next = { ...optimisticStatus };
    const status: 'starting' | 'stopping' = action === 'start' ? 'starting' : 'stopping';
    const now = Date.now();
    for (const guest of guests) {
      const key = guestKey(guest);
      next[key] = status;
      optimisticMeta.set(key, {
        action,
        startedAt: now,
        sawTransition: false,
      });
    }
    optimisticStatus = next;
  }

  function clearOptimisticKeys(keys: string[]): void {
    let changed = false;
    const next = { ...optimisticStatus };
    for (const key of keys) {
      if (key in next) {
        delete next[key];
        changed = true;
      }
      optimisticMeta.delete(key);
    }
    if (changed) {
      optimisticStatus = next;
    }
  }

  function reconcileSnapshot(snap: Snapshot): void {
    const guestMap = new Map<string, GuestSummary>();
    for (const g of snap.guests) {
      guestMap.set(guestKey(g), g);
    }

    const toClear: string[] = [];
    const now = Date.now();
    for (const [key, override] of Object.entries(optimisticStatus)) {
      const guest = guestMap.get(key);
      const meta = optimisticMeta.get(key);
      if (!guest || !meta) {
        toClear.push(key);
        continue;
      }

      const elapsed = now - meta.startedAt;
      if (override === 'starting' && guest.status === 'running') {
        toClear.push(key);
      } else if (
        (meta.action === 'shutdown' || meta.action === 'stop') &&
        guest.status === 'stopped'
      ) {
        toClear.push(key);
      } else if (meta.action === 'reboot') {
        if (guest.status === 'stopped') {
          meta.sawTransition = true;
        } else if (
          (meta.sawTransition && guest.status === 'running') ||
          elapsed >= 8000
        ) {
          toClear.push(key);
        }
      } else if (elapsed >= 30_000) {
        toClear.push(key);
      }
    }
    if (toClear.length > 0) {
      clearOptimisticKeys(toClear);
    }

    if (snap.read_only) {
      if (selectedIds.size > 0) {
        selectedIds = new Set();
      }
      return;
    }

    if (selectedIds.size > 0) {
      let pruned = false;
      const next = new Set<string>();
      for (const id of selectedIds) {
        const g = guestMap.get(id);
        if (g && !g.template) {
          next.add(id);
        } else {
          pruned = true;
        }
      }
      if (pruned) {
        selectedIds = next;
      }
    }
  }

  function dismissToast(id: string): void {
    const timer = toastTimers.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      toastTimers.delete(id);
    }
    toasts = toasts.filter((t) => t.id !== id);
  }

  function pushToast(input: Omit<ToastItem, 'id'>): void {
    const id = `toast-${++toastSeq}`;
    const item: ToastItem = { id, ...input };
    toasts = [...toasts, item];
    if (item.tone !== 'err') {
      const timer = window.setTimeout(() => {
        dismissToast(id);
      }, TOAST_AUTO_DISMISS_MS);
      toastTimers.set(id, timer);
    }
  }

  function buildConfirmation(action: PowerAction, guests: GuestSummary[]): PendingConfirmation {
    const actionLabel = formatActionLabel(action);
    const isBulk = guests.length > 1;
    const singleLabel = guests.length === 1 ? guestLabel(guests[0]) : '';
    const title = isBulk
      ? `${actionLabel} ${guests.length} guests?`
      : `${actionLabel} ${singleLabel}?`;

    let description = '';
    if (action === 'stop') {
      description = isBulk
        ? 'Force stop immediately powers off the selected guests without a graceful OS shutdown. Unsaved data may be lost.'
        : `Force stop immediately powers off ${singleLabel} without a graceful OS shutdown. Unsaved data may be lost.`;
    } else if (action === 'reboot') {
      description = isBulk
        ? 'Rebooting will restart the selected guests and interrupt active connections and processes.'
        : `Rebooting will restart ${singleLabel} and interrupt active connections and processes.`;
    } else {
      description = isBulk
        ? 'Graceful shutdown sends an ACPI/shutdown signal to the selected guests.'
        : `Graceful shutdown sends an ACPI/shutdown signal to ${singleLabel}.`;
    }

    return {
      action,
      guests,
      title,
      description,
      targets: isBulk ? guests.map((g) => guestLabel(g)) : [],
      confirmLabel: isBulk ? `${actionLabel} (${guests.length})` : actionLabel,
      tone: action === 'stop' ? 'danger' : 'warn',
    };
  }

  async function executeSinglePower(guest: GuestSummary, action: PowerAction): Promise<void> {
    const key = guestKey(guest);
    const label = guestLabel(guest);
    const actionLabel = formatActionLabel(action);
    setOptimistic([guest], action);

    try {
      const res = await triggerPowerAction(guest.node, guest.type, guest.vmid, action);
      pushToast({
        tone: 'ok',
        message: `${actionLabel} started for ${label}`,
        taskNode: res.node,
        taskUpid: res.upid,
      });
    } catch (err) {
      clearOptimisticKeys([key]);
      const msg = err instanceof Error ? err.message : 'Request failed';
      pushToast({
        tone: 'err',
        message: `${actionLabel} failed for ${label}: ${msg}`,
      });
    }
  }

  async function executeBulkPower(guests: GuestSummary[], action: PowerAction): Promise<void> {
    if (guests.length === 0) {
      return;
    }
    const actionLabel = formatActionLabel(action);
    const keys = guests.map((g) => guestKey(g));
    const byTarget = new Map<string, GuestSummary>();
    const targets: BulkPowerTarget[] = guests.map((g) => {
      byTarget.set(`${g.node}:${g.type}:${g.vmid}`, g);
      return { node: g.node, type: g.type, vmid: g.vmid };
    });

    setOptimistic(guests, action);
    selectedIds = new Set();

    try {
      const res = await triggerBulkPower(action, targets);
      const failedKeys: string[] = [];

      for (const item of res.results) {
        const matched = byTarget.get(`${item.node}:${item.type}:${item.vmid}`);
        const label = matched ? guestLabel(matched) : `${item.type.toUpperCase()} #${item.vmid}`;
        if (item.ok) {
          pushToast({
            tone: 'ok',
            message: `${actionLabel} started for ${label}`,
            taskNode: item.node,
            taskUpid: item.upid,
          });
        } else {
          if (matched) {
            failedKeys.push(guestKey(matched));
          }
          pushToast({
            tone: 'err',
            message: `${actionLabel} failed for ${label}: ${item.error || 'Unknown error'}`,
          });
        }
      }

      if (failedKeys.length > 0) {
        clearOptimisticKeys(failedKeys);
      }
    } catch (err) {
      clearOptimisticKeys(keys);
      const msg = err instanceof Error ? err.message : 'Request failed';
      pushToast({
        tone: 'err',
        message: `Bulk ${actionLabel.toLowerCase()} failed: ${msg}`,
      });
    }
  }

  function handleSinglePowerRequest(guest: GuestSummary, action: PowerAction): void {
    if (readOnly || guest.template) {
      return;
    }
    if (!actionRequiresConfirmation(action)) {
      void executeSinglePower(guest, action);
      return;
    }
    pendingConfirm = buildConfirmation(action, [guest]);
  }

  function handleBulkPowerRequest(action: PowerAction): void {
    if (readOnly) {
      return;
    }
    const targets = allGuests.filter((g) => !g.template && selectedIds.has(guestKey(g)));
    if (targets.length === 0) {
      return;
    }
    if (!actionRequiresConfirmation(action)) {
      void executeBulkPower(targets, action);
      return;
    }
    pendingConfirm = buildConfirmation(action, targets);
  }

  function requestGenericConfirm(req: {
    title: string;
    description: string;
    targets?: string[];
    confirmLabel: string;
    tone?: 'primary' | 'warn' | 'danger';
    onConfirm: () => void;
  }): void {
    pendingConfirm = {
      title: req.title,
      description: req.description,
      targets: req.targets ?? [],
      confirmLabel: req.confirmLabel,
      tone: req.tone ?? 'warn',
      onConfirmAction: req.onConfirm,
    };
  }

  function handleConfirmDialog(): void {
    const current = pendingConfirm;
    pendingConfirm = null;
    if (!current) {
      return;
    }
    if (current.onConfirmAction) {
      current.onConfirmAction();
      return;
    }
    if (current.guests && current.action) {
      if (current.guests.length === 1) {
        void executeSinglePower(current.guests[0], current.action);
      } else {
        void executeBulkPower(current.guests, current.action);
      }
    }
  }

  function handleCancelDialog(): void {
    pendingConfirm = null;
  }

  function handleToggleSelect(id: string): void {
    if (readOnly) {
      return;
    }
    const next = new Set(selectedIds);
    if (next.has(id)) {
      next.delete(id);
    } else {
      next.add(id);
    }
    selectedIds = next;
  }

  function handleToggleSelectAll(): void {
    if (readOnly || selectableFilteredKeys.length === 0) {
      return;
    }
    const next = new Set(selectedIds);
    if (allVisibleSelected) {
      for (const key of selectableFilteredKeys) {
        next.delete(key);
      }
    } else {
      for (const key of selectableFilteredKeys) {
        next.add(key);
      }
    }
    selectedIds = next;
  }

  function handleClearSelection(): void {
    selectedIds = new Set();
  }

  function openTasksDrawer(target: { node: string; upid: string } | null = null): void {
    drawerTarget = target;
    drawerOpen = true;
  }

  function closeTasksDrawer(): void {
    clearPrefixG();
    paletteOpen = false;
    shortcutsOpen = false;
    drawerOpen = false;
    drawerTarget = null;
    drawerRunningCount = 0;
  }

  function updateFilterState(next: FilterState): void {
    filterState = next;
    const search = serializeFilterState(next);
    lastDashboardSearch = search;
    if (typeof window !== 'undefined' && route.kind === 'dashboard') {
      window.history.replaceState(null, '', `/${search}`);
    }
  }

  function navigateToGuest(guest: GuestSummary, tab: GuestDetailTab = 'overview'): void {
    if (route.kind === 'dashboard') {
      lastDashboardSearch = serializeFilterState(filterState);
    }
    const guestType: 'qemu' | 'lxc' = guest.type === 'lxc' ? 'lxc' : 'qemu';
    const nextPath = buildGuestPath(guest.node, guestType, guest.vmid, tab);
    if (typeof window !== 'undefined') {
      window.history.pushState(null, '', nextPath);
      window.scrollTo({ top: 0 });
    }
    route = {
      kind: 'guest',
      node: guest.node,
      type: guestType,
      vmid: guest.vmid,
      tab,
    };
  }

  function navigateToDashboard(): void {
    if (typeof window !== 'undefined') {
      window.history.pushState(null, '', `/${lastDashboardSearch}`);
      window.scrollTo({ top: 0 });
    }
    route = { kind: 'dashboard' };
  }

  function navigateToSettings(): void {
    if (route.kind === 'settings') {
      navigateToDashboard();
      return;
    }
    if (route.kind === 'dashboard') {
      lastDashboardSearch = serializeFilterState(filterState);
    }
    const nextPath = buildSettingsPath();
    if (typeof window !== 'undefined') {
      window.history.pushState(null, '', nextPath);
      window.scrollTo({ top: 0 });
    }
    route = { kind: 'settings' };
  }

  function resetAuthenticatedState(notice: string | null): void {
    for (const timer of toastTimers.values()) {
      window.clearTimeout(timer);
    }
    toastTimers.clear();
    optimisticMeta.clear();
    optimisticStatus = {};
    snapshot = null;
    selectedIds = new Set();
    toasts = [];
    clearPrefixG();
    paletteOpen = false;
    shortcutsOpen = false;
    drawerOpen = false;
    drawerTarget = null;
    drawerRunningCount = 0;
    pendingConfirm = null;
    streamState = 'connecting';
    authSession = null;
    setCsrfToken(null);
    authNotice = notice;
    authState = 'unauthenticated';
  }

  function handleUnauthorized(): void {
    if (authState === 'unauthenticated') {
      return;
    }
    resetAuthenticatedState('Your session expired. Please sign in again.');
  }

  function handleLoginSuccess(session: AuthSession): void {
    setCsrfToken(session.csrf_token);
    authSession = session;
    authNotice = null;
    streamState = 'connecting';
    authState = 'authenticated';
  }

  async function handleSignOut(): Promise<void> {
    if (signingOut) {
      return;
    }
    signingOut = true;
    try {
      await logout();
    } catch {
      // Always clear local session state even if the backend session already expired.
    } finally {
      signingOut = false;
      resetAuthenticatedState(null);
    }
  }

  function handleGuestTabChange(nextTab: GuestDetailTab): void {
    if (route.kind !== 'guest' || route.tab === nextTab) {
      return;
    }
    const nextPath = buildGuestPath(route.node, route.type, route.vmid, nextTab);
    if (typeof window !== 'undefined') {
      window.history.pushState(null, '', nextPath);
    }
    route = {
      ...route,
      tab: nextTab,
    };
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

  function clearPrefixG(): void {
    pendingPrefixG = false;
    if (prefixGTimer !== null) {
      window.clearTimeout(prefixGTimer);
      prefixGTimer = null;
    }
  }

  function armPrefixG(): void {
    clearPrefixG();
    pendingPrefixG = true;
    prefixGTimer = window.setTimeout(() => {
      pendingPrefixG = false;
      prefixGTimer = null;
    }, 800);
  }

  function focusDashboardSearch(): void {
    const focusInput = (): void => {
      const el = document.getElementById('guest-search-input');
      if (el instanceof HTMLInputElement) {
        el.focus();
        el.select();
      }
    };

    if (route.kind !== 'dashboard') {
      navigateToDashboard();
      void tick().then(focusInput);
      return;
    }

    focusInput();
  }

  function handleCommandExecute(action: CommandAction): void {
    switch (action.kind) {
      case 'open_guest':
        navigateToGuest(action.guest, action.tab ?? 'overview');
        return;
      case 'power':
        handleSinglePowerRequest(action.guest, action.powerAction);
        return;
      case 'navigate_dashboard':
        navigateToDashboard();
        return;
      case 'navigate_settings':
        navigateToSettings();
        return;
      case 'open_tasks':
        openTasksDrawer(null);
        return;
      case 'open_shortcuts':
        shortcutsOpen = true;
        return;
      case 'set_theme':
        handleThemeChange(action.theme);
        return;
      case 'sign_out':
        void handleSignOut();
        return;
    }
  }

  function handleGlobalKeydown(event: KeyboardEvent): void {
    if (authState !== 'authenticated') {
      clearPrefixG();
      return;
    }

    if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === 'k') {
      clearPrefixG();
      if (pendingConfirm !== null) {
        return;
      }
      event.preventDefault();
      shortcutsOpen = false;
      if (drawerOpen) {
        closeTasksDrawer();
      }
      paletteOpen = !paletteOpen;
      return;
    }

    if (pendingConfirm !== null || paletteOpen || shortcutsOpen || drawerOpen) {
      clearPrefixG();
      return;
    }

    if (event.ctrlKey || event.metaKey || event.altKey) {
      clearPrefixG();
      return;
    }

    if (isEditableTarget(event.target)) {
      clearPrefixG();
      return;
    }

    if (pendingPrefixG) {
      const key = event.key.toLowerCase();
      clearPrefixG();
      if (key === 'd') {
        event.preventDefault();
        navigateToDashboard();
        return;
      }
      if (key === 's') {
        event.preventDefault();
        navigateToSettings();
        return;
      }
      if (key === 't') {
        event.preventDefault();
        openTasksDrawer(null);
        return;
      }
    }

    if (event.key === '/') {
      event.preventDefault();
      focusDashboardSearch();
      return;
    }

    if (event.key === '?') {
      event.preventDefault();
      shortcutsOpen = true;
      return;
    }

    if (event.key.toLowerCase() === 'g' && !event.repeat) {
      armPrefixG();
    }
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

  $effect(() => {
    if (authState !== 'authenticated') {
      return;
    }

    let active = true;
    let authVerifyInFlight = false;

    const disconnect = connectEvents(
      (snap) => {
        snapshot = snap;
        nowMs = Date.now();
        reconcileSnapshot(snap);
      },
      (state) => {
        streamState = state;
      },
      () => {
        if (!active || authVerifyInFlight) {
          return;
        }
        authVerifyInFlight = true;
        void fetchAuthMe()
          .then((session) => {
            if (!active) {
              return;
            }
            setCsrfToken(session.csrf_token);
            authSession = session;
          })
          .catch((err) => {
            if (!active) {
              return;
            }
            if (err instanceof ApiError && err.status === 401) {
              handleUnauthorized();
            }
          })
          .finally(() => {
            authVerifyInFlight = false;
          });
      },
    );

    return () => {
      active = false;
      disconnect();
    };
  });

  onMount(() => {
    applyTheme(theme);
    setUnauthorizedHandler(handleUnauthorized);

    const handlePopState = (): void => {
      const nextRoute = parseAppRoute(window.location.pathname, window.location.search);
      route = nextRoute;
      if (nextRoute.kind === 'dashboard') {
        const nextFilters = parseFilterState(window.location.search);
        filterState = nextFilters;
        lastDashboardSearch = serializeFilterState(nextFilters);
      }
    };

    window.addEventListener('popstate', handlePopState);

    const authController = new AbortController();
    void fetchAuthMe(authController.signal)
      .then((session) => {
        if (authController.signal.aborted) {
          return;
        }
        setCsrfToken(session.csrf_token);
        authSession = session;
        authNotice = null;
        authState = 'authenticated';
      })
      .catch(() => {
        if (authController.signal.aborted) {
          return;
        }
        setCsrfToken(null);
        authSession = null;
        authNotice = null;
        authState = 'unauthenticated';
      });

    return () => {
      authController.abort();
      setUnauthorizedHandler(null);
      window.removeEventListener('popstate', handlePopState);
      clearPrefixG();
      for (const timer of toastTimers.values()) {
        window.clearTimeout(timer);
      }
      toastTimers.clear();
    };
  });
</script>

<svelte:window onkeydown={handleGlobalKeydown} />

{#if authState === 'checking'}
  <div class="m6-checking-shell" role="status" aria-live="polite">
    <div class="m6-checking-card">
      <div class="m6-login-brand">
        <img class="brand-emblem m6-login-emblem" src="/logo.png" alt="" width="40" height="40" />
        <span class="m6-checking-title">Manago</span>
      </div>
      <div class="m6-checking-status">
        <span class="m6-spinner m6-spinner-ink" aria-hidden="true"></span>
        <span>Checking session…</span>
      </div>
      <div class="skeleton skeleton-line" aria-hidden="true"></div>
      <div class="skeleton skeleton-sub" aria-hidden="true"></div>
    </div>
  </div>
{:else if authState === 'unauthenticated'}
  <LoginView notice={authNotice} onSuccess={handleLoginSuccess} />
{:else}
  <div class="app-shell">
    <a class="skip-link" href="#main-content">Skip to main content</a>
    <header class="topbar">
      <div class="topbar-brand">
        <div class="brand-row">
          <img class="brand-emblem" src="/logo.png" alt="" width="32" height="32" />
          <h1 class="app-title">Manago</h1>
          {#if readOnly}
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

        <button
          type="button"
          class="btn-secondary palette-trigger-btn"
          aria-label="Open command palette"
          aria-keyshortcuts="Control+K Meta+K"
          onclick={() => {
            shortcutsOpen = false;
            paletteOpen = true;
          }}
        >
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
            <path
              fill-rule="evenodd"
              d="M9 3.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11ZM2 9a7 7 0 1 1 12.452 4.391l3.328 3.329a.75.75 0 1 1-1.06 1.06l-3.329-3.328A7 7 0 0 1 2 9Z"
              clip-rule="evenodd"
            />
          </svg>
          <span>Commands</span>
          <kbd class="kbd-chip" aria-hidden="true">Ctrl+K</kbd>
        </button>

        <button
          type="button"
          class="btn-secondary tasks-trigger-btn"
          aria-haspopup="dialog"
          aria-expanded={drawerOpen}
          onclick={() => openTasksDrawer(null)}
        >
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
            <path
              fill-rule="evenodd"
              d="M6 4.75A.75.75 0 0 1 6.75 4h10.5a.75.75 0 0 1 0 1.5H6.75A.75.75 0 0 1 6 4.75ZM6 10a.75.75 0 0 1 .75-.75h10.5a.75.75 0 0 1 0 1.5H6.75A.75.75 0 0 1 6 10Zm0 5.25a.75.75 0 0 1 .75-.75h10.5a.75.75 0 0 1 0 1.5H6.75a.75.75 0 0 1-.75-.75ZM3.25 4.75a.75.75 0 1 1-1.5 0 .75.75 0 0 1 1.5 0Zm0 5.25a.75.75 0 1 1-1.5 0 .75.75 0 0 1 1.5 0Zm0 5.25a.75.75 0 1 1-1.5 0 .75.75 0 0 1 1.5 0Z"
              clip-rule="evenodd"
            />
          </svg>
          <span>Tasks</span>
          {#if activeTasksCount > 0}
            <span class="tasks-count-badge" aria-label={`${activeTasksCount} active`}>
              {activeTasksCount}
            </span>
          {/if}
        </button>

        <button
          type="button"
          class="btn-secondary m6-header-btn"
          aria-pressed={route.kind === 'settings'}
          onclick={navigateToSettings}
        >
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
            <path
              fill-rule="evenodd"
              d="M7.84 1.804A1 1 0 0 1 8.82 1h2.36a1 1 0 0 1 .98.804l.331 1.652a6.993 6.993 0 0 1 1.929 1.115l1.598-.54a1 1 0 0 1 1.186.447l1.18 2.044a1 1 0 0 1-.205 1.251l-1.267 1.113a7.047 7.047 0 0 1 0 2.228l1.267 1.113a1 1 0 0 1 .206 1.25l-1.18 2.045a1 1 0 0 1-1.187.447l-1.598-.54a6.993 6.993 0 0 1-1.929 1.115l-.33 1.652a1 1 0 0 1-.98.804H8.82a1 1 0 0 1-.98-.804l-.331-1.652a6.993 6.993 0 0 1-1.929-1.115l-1.598.54a1 1 0 0 1-1.186-.447l-1.18-2.044a1 1 0 0 1 .205-1.251l1.267-1.114a7.05 7.05 0 0 1 0-2.227L1.821 7.773a1 1 0 0 1-.206-1.25l1.18-2.045a1 1 0 0 1 1.187-.447l1.598.54A6.992 6.992 0 0 1 7.51 3.456l.33-1.652ZM10 13a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z"
              clip-rule="evenodd"
            />
          </svg>
          <span>Settings</span>
        </button>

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

        <button
          type="button"
          class="btn-secondary shortcuts-trigger-btn"
          aria-label="Keyboard shortcuts"
          aria-keyshortcuts="Shift+/"
          onclick={() => {
            paletteOpen = false;
            shortcutsOpen = true;
          }}
        >
          ?
        </button>

        <button
          type="button"
          class="btn-secondary m6-header-btn"
          disabled={signingOut}
          aria-busy={signingOut}
          onclick={() => void handleSignOut()}
        >
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
            <path
              fill-rule="evenodd"
              d="M3 4.25A2.25 2.25 0 0 1 5.25 2h5.5A2.25 2.25 0 0 1 13 4.25v2a.75.75 0 0 1-1.5 0v-2a.75.75 0 0 0-.75-.75h-5.5a.75.75 0 0 0-.75.75v11.5c0 .414.336.75.75.75h5.5a.75.75 0 0 0 .75-.75v-2a.75.75 0 0 1 1.5 0v2A2.25 2.25 0 0 1 10.75 18h-5.5A2.25 2.25 0 0 1 3 15.75V4.25Z"
              clip-rule="evenodd"
            />
            <path
              fill-rule="evenodd"
              d="M19 10a.75.75 0 0 0-.75-.75H8.704l1.048-.943a.75.75 0 1 0-1.004-1.114l-2.5 2.25a.75.75 0 0 0 0 1.114l2.5 2.25a.75.75 0 1 0 1.004-1.114l-1.048-.943h9.546A.75.75 0 0 0 19 10Z"
              clip-rule="evenodd"
            />
          </svg>
          <span>{signingOut ? 'Signing out…' : 'Sign out'}</span>
        </button>
      </div>
    </header>

    <main id="main-content" class="dashboard-main" tabindex="-1">
      {#if showAlertBanner && snapshot && route.kind !== 'settings'}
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

      {#if route.kind === 'settings' && authSession}
        <SettingsView
          session={authSession}
          {theme}
          {signingOut}
          onThemeChange={handleThemeChange}
          onBack={navigateToDashboard}
          onSignOut={() => void handleSignOut()}
        />
      {:else if route.kind === 'guest'}
      <GuestDetail
        node={route.node}
        type={route.type}
        vmid={route.vmid}
        tab={route.tab}
        liveGuest={activeLiveGuest}
        proxmoxUrl={snapshot?.proxmox_url}
        {readOnly}
        onBack={navigateToDashboard}
        onTabChange={handleGuestTabChange}
        onPowerAction={handleSinglePowerRequest}
        onRequestConfirm={requestGenericConfirm}
        onNotify={pushToast}
        onViewTask={(node, upid) => openTasksDrawer({ node, upid })}
      />
    {:else}
      <NodeSummaryStrip {nodes} loading={!hasReceivedInitial} />

      <FilterBar
        {filterState}
        {availableTags}
        filteredCount={filteredGuests.length}
        {totalCount}
        {readOnly}
        selectableCount={selectableFilteredKeys.length}
        allSelected={allVisibleSelected}
        onToggleSelectAll={handleToggleSelectAll}
        onChange={updateFilterState}
        onClear={handleClearFilters}
      />

      <BulkActionBar
        selectedCount={selectedIds.size}
        {readOnly}
        onAction={handleBulkPowerRequest}
        onClear={handleClearSelection}
      />

      {#if filterState.view === 'table'}
        <GuestTable
          guests={filteredGuests}
          {totalCount}
          loading={!hasReceivedInitial}
          hasFilters={activeFilters}
          activeTag={filterState.tag}
          showNode={nodes.length > 1}
          {readOnly}
          proxmoxUrl={snapshot?.proxmox_url}
          {selectedIds}
          sort={filterState.sort}
          dir={filterState.dir}
          onSort={handleTableSort}
          onToggleSelect={handleToggleSelect}
          onPowerAction={handleSinglePowerRequest}
          onOpenDetail={(guest) => navigateToGuest(guest)}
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
          {readOnly}
          proxmoxUrl={snapshot?.proxmox_url}
          {selectedIds}
          onToggleSelect={handleToggleSelect}
          onPowerAction={handleSinglePowerRequest}
          onOpenDetail={(guest) => navigateToGuest(guest)}
          onToggleTag={handleToggleTag}
          onClearFilters={handleClearFilters}
        />
      {/if}
    {/if}
  </main>
</div>

<CommandPalette
  open={paletteOpen}
  guests={allGuests}
  {readOnly}
  {theme}
  onClose={() => {
    paletteOpen = false;
  }}
  onExecute={handleCommandExecute}
/>

<ShortcutsHelp
  open={shortcutsOpen}
  onClose={() => {
    shortcutsOpen = false;
  }}
/>

<ConfirmDialog
  open={pendingConfirm !== null}
  title={pendingConfirm?.title ?? ''}
  description={pendingConfirm?.description ?? ''}
  targets={pendingConfirm?.targets ?? []}
  confirmLabel={pendingConfirm?.confirmLabel ?? 'Confirm'}
  tone={pendingConfirm?.tone ?? 'warn'}
  onConfirm={handleConfirmDialog}
  onCancel={handleCancelDialog}
/>

<TasksDrawer
  open={drawerOpen}
  initialTask={drawerTarget}
  onClose={closeTasksDrawer}
  onRunningCountChange={(count) => {
    drawerRunningCount = count;
  }}
/>

<ToastStack
  {toasts}
  onDismiss={dismissToast}
  onViewTask={(node, upid) => openTasksDrawer({ node, upid })}
/>
{/if}
