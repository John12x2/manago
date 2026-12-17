import { formatActionLabel } from './format.ts';
import type { GuestDetailTab, GuestSummary, PowerAction, ThemeMode } from './types.ts';

export type CommandGroup = 'Actions' | 'Guests' | 'Navigation' | 'Appearance' | 'Account';

export type CommandAction =
  | { kind: 'open_guest'; guest: GuestSummary; tab?: GuestDetailTab }
  | { kind: 'power'; guest: GuestSummary; powerAction: PowerAction }
  | { kind: 'navigate_dashboard' }
  | { kind: 'navigate_settings' }
  | { kind: 'open_tasks' }
  | { kind: 'open_shortcuts' }
  | { kind: 'set_theme'; theme: ThemeMode }
  | { kind: 'sign_out' };

export interface CommandItem {
  id: string;
  group: CommandGroup;
  label: string;
  subtitle?: string;
  badge?: string;
  shortcutHint?: string;
  disabled?: boolean;
  disabledReason?: string;
  action: CommandAction;
}

const MAX_RESULTS = 24;
const MAX_EMPTY_GUESTS = 12;
const MAX_VERB_ACTIONS = 12;

type VerbSpec =
  | { phrase: string; kind: 'power'; powerAction: PowerAction }
  | { phrase: string; kind: 'tab'; tab: Extract<GuestDetailTab, 'snapshots' | 'backups'> };

const VERB_SPECS: readonly VerbSpec[] = [
  { phrase: 'force stop', kind: 'power', powerAction: 'stop' },
  { phrase: 'force-stop', kind: 'power', powerAction: 'stop' },
  { phrase: 'shut down', kind: 'power', powerAction: 'shutdown' },
  { phrase: 'snapshots', kind: 'tab', tab: 'snapshots' },
  { phrase: 'snapshot', kind: 'tab', tab: 'snapshots' },
  { phrase: 'shutdown', kind: 'power', powerAction: 'shutdown' },
  { phrase: 'restart', kind: 'power', powerAction: 'reboot' },
  { phrase: 'backups', kind: 'tab', tab: 'backups' },
  { phrase: 'backup', kind: 'tab', tab: 'backups' },
  { phrase: 'vzdump', kind: 'tab', tab: 'backups' },
  { phrase: 'reboot', kind: 'power', powerAction: 'reboot' },
  { phrase: 'snaps', kind: 'tab', tab: 'snapshots' },
  { phrase: 'start', kind: 'power', powerAction: 'start' },
  { phrase: 'snap', kind: 'tab', tab: 'snapshots' },
  { phrase: 'boot', kind: 'power', powerAction: 'start' },
  { phrase: 'stop', kind: 'power', powerAction: 'stop' },
  { phrase: 'kill', kind: 'power', powerAction: 'stop' },
];

const STATIC_SEARCH_KEYWORDS: Record<string, readonly string[]> = {
  'nav-dashboard': ['dashboard', 'home', 'guests', 'overview', 'go'],
  'nav-settings': ['settings', 'config', 'configuration', 'proxmox', 'tls', 'go'],
  'nav-tasks': ['tasks', 'recent', 'logs', 'jobs', 'history'],
  'nav-shortcuts': ['shortcuts', 'keyboard', 'keys', 'help', 'hotkeys'],
  'theme-system': ['theme', 'appearance', 'system', 'auto'],
  'theme-light': ['theme', 'appearance', 'light', 'bright'],
  'theme-dark': ['theme', 'appearance', 'dark', 'night'],
  'account-signout': ['sign', 'out', 'signout', 'logout', 'account', 'session'],
};

const CANONICAL_GROUP_ORDER: Record<CommandGroup, number> = {
  Actions: 0,
  Guests: 1,
  Navigation: 2,
  Appearance: 3,
  Account: 4,
};

function compareGuests(a: GuestSummary, b: GuestSummary): number {
  return a.vmid - b.vmid || a.node.localeCompare(b.node) || a.id.localeCompare(b.id);
}

function formatGuestTypeLabel(type: string): string {
  if (type === 'qemu') {
    return 'VM';
  }
  if (type === 'lxc') {
    return 'LXC';
  }
  return type ? type.toUpperCase() : 'GUEST';
}

function guestDisplayName(guest: GuestSummary): string {
  return guest.name || `Guest ${guest.vmid}`;
}

function buildStaticCommands(currentTheme: ThemeMode): CommandItem[] {
  return [
    {
      id: 'nav-dashboard',
      group: 'Navigation',
      label: 'Go to Dashboard',
      shortcutHint: 'g d',
      action: { kind: 'navigate_dashboard' },
    },
    {
      id: 'nav-settings',
      group: 'Navigation',
      label: 'Go to Settings',
      shortcutHint: 'g s',
      action: { kind: 'navigate_settings' },
    },
    {
      id: 'nav-tasks',
      group: 'Navigation',
      label: 'Open Recent Tasks',
      shortcutHint: 'g t',
      action: { kind: 'open_tasks' },
    },
    {
      id: 'nav-shortcuts',
      group: 'Navigation',
      label: 'Keyboard Shortcuts',
      shortcutHint: '?',
      action: { kind: 'open_shortcuts' },
    },
    {
      id: 'theme-system',
      group: 'Appearance',
      label: 'Theme: System',
      badge: currentTheme === 'system' ? 'Active' : undefined,
      action: { kind: 'set_theme', theme: 'system' },
    },
    {
      id: 'theme-light',
      group: 'Appearance',
      label: 'Theme: Light',
      badge: currentTheme === 'light' ? 'Active' : undefined,
      action: { kind: 'set_theme', theme: 'light' },
    },
    {
      id: 'theme-dark',
      group: 'Appearance',
      label: 'Theme: Dark',
      badge: currentTheme === 'dark' ? 'Active' : undefined,
      action: { kind: 'set_theme', theme: 'dark' },
    },
    {
      id: 'account-signout',
      group: 'Account',
      label: 'Sign out',
      action: { kind: 'sign_out' },
    },
  ];
}

function buildGuestOpenItem(guest: GuestSummary): CommandItem {
  const name = guestDisplayName(guest);
  const typeLabel = formatGuestTypeLabel(guest.type);
  return {
    id: `guest-open-${guest.id}`,
    group: 'Guests',
    label: `Open ${name} (#${guest.vmid})`,
    subtitle: `${guest.node} · ${typeLabel} · ${guest.status}`,
    badge: guest.status,
    action: { kind: 'open_guest', guest },
  };
}

/**
 * Builds the full deterministic list of command palette items for the current workspace state.
 */
export function buildCommandItems(
  guests: GuestSummary[],
  readOnly: boolean,
  currentTheme: ThemeMode,
): CommandItem[] {
  void readOnly;
  const staticItems = buildStaticCommands(currentTheme);
  const sortedGuests = [...guests].sort(compareGuests);
  const guestItems = sortedGuests.map(buildGuestOpenItem);

  const navItems = staticItems.filter((item) => item.group === 'Navigation');
  const appearanceItems = staticItems.filter((item) => item.group === 'Appearance');
  const accountItems = staticItems.filter((item) => item.group === 'Account');

  return [...navItems, ...guestItems, ...appearanceItems, ...accountItems];
}

function getGuestTypeTokens(type: string): string[] {
  const lower = type.toLowerCase();
  if (lower === 'qemu') {
    return ['qemu', 'vm'];
  }
  if (lower === 'lxc') {
    return ['lxc', 'ct', 'container'];
  }
  return lower ? [lower] : [];
}

function scoreGuestMatch(guest: GuestSummary, tokens: readonly string[], rawQuery: string): number | null {
  if (tokens.length === 0) {
    return 1;
  }

  const name = guest.name.toLowerCase();
  const vmid = String(guest.vmid);
  const node = guest.node.toLowerCase();
  const status = guest.status.toLowerCase();
  const typeTokens = getGuestTypeTokens(guest.type);
  const tags = guest.tags.map((tag) => tag.toLowerCase());
  const templateToken = guest.template ? 'template' : '';

  let score = 0;

  for (const token of tokens) {
    const matchesName = name.includes(token);
    const matchesVmid = vmid.includes(token);
    const matchesNode = node.includes(token);
    const matchesType = typeTokens.some((t) => t.includes(token));
    const matchesStatus = status.includes(token);
    const matchesTag = tags.some((t) => t.includes(token));
    const matchesTemplate = templateToken !== '' && templateToken.includes(token);

    if (
      !matchesName &&
      !matchesVmid &&
      !matchesNode &&
      !matchesType &&
      !matchesStatus &&
      !matchesTag &&
      !matchesTemplate
    ) {
      return null;
    }

    if (vmid === token || name === token) {
      score += 500;
    } else if (
      name.startsWith(token) ||
      vmid.startsWith(token) ||
      node.startsWith(token) ||
      tags.some((t) => t.startsWith(token)) ||
      typeTokens.some((t) => t === token)
    ) {
      score += 120;
    } else {
      score += 20;
    }
  }

  if (vmid === rawQuery || name === rawQuery) {
    score += 1000;
  } else if (name.startsWith(rawQuery) || vmid.startsWith(rawQuery)) {
    score += 300;
  }

  return score;
}

function scoreStaticMatch(item: CommandItem, tokens: readonly string[], rawQuery: string): number | null {
  const label = item.label.toLowerCase();
  const group = item.group.toLowerCase();
  const hint = item.shortcutHint?.toLowerCase() ?? '';
  const keywords = STATIC_SEARCH_KEYWORDS[item.id] ?? [];
  const words = [
    ...label.split(/[\s:()]+/).filter(Boolean),
    group,
    ...keywords,
  ];

  let score = 0;

  for (const token of tokens) {
    const matchesLabel = label.includes(token);
    const matchesGroup = group.includes(token);
    const matchesHint = hint.includes(token);
    const matchesKeyword = keywords.some((kw) => kw.includes(token));

    if (!matchesLabel && !matchesGroup && !matchesHint && !matchesKeyword) {
      return null;
    }

    if (words.some((w) => w === token)) {
      score += 400;
    } else if (label.startsWith(token) || words.some((w) => w.startsWith(token))) {
      score += 120;
    } else {
      score += 20;
    }
  }

  if (label === rawQuery) {
    score += 1000;
  } else if (label.startsWith(rawQuery)) {
    score += 300;
  }

  return score;
}

function matchVerbPrefix(collapsedQuery: string): { spec: VerbSpec; targetTokens: string[]; restQuery: string } | null {
  for (const spec of VERB_SPECS) {
    if (collapsedQuery === spec.phrase || collapsedQuery.startsWith(`${spec.phrase} `)) {
      const restQuery = collapsedQuery.slice(spec.phrase.length).trim();
      const targetTokens = restQuery === '' ? [] : restQuery.split(' ');
      return { spec, targetTokens, restQuery };
    }
  }
  return null;
}

function evaluatePowerState(
  guest: GuestSummary,
  powerAction: PowerAction,
  readOnly: boolean,
): { disabled: boolean; disabledReason?: string; fitScore: number } {
  let fitScore = 0;
  if (powerAction === 'start') {
    if (guest.status === 'stopped') {
      fitScore = 3;
    } else if (guest.status === 'paused') {
      fitScore = 2;
    } else if (guest.status === 'unknown') {
      fitScore = 1;
    }
  } else if (guest.status === 'running') {
    fitScore = 3;
  } else if (guest.status === 'paused') {
    fitScore = powerAction === 'stop' ? 2 : 1;
  } else if (guest.status === 'unknown') {
    fitScore = 1;
  }

  if (readOnly) {
    return { disabled: true, disabledReason: 'Read-only mode', fitScore };
  }
  if (guest.status === 'starting') {
    return { disabled: true, disabledReason: 'Guest is starting', fitScore };
  }
  if (guest.status === 'stopping') {
    return { disabled: true, disabledReason: 'Guest is stopping', fitScore };
  }
  if (powerAction === 'start' && guest.status === 'running') {
    return { disabled: true, disabledReason: 'Already running', fitScore };
  }
  if (
    (powerAction === 'shutdown' || powerAction === 'reboot' || powerAction === 'stop') &&
    guest.status === 'stopped'
  ) {
    return { disabled: true, disabledReason: 'Guest is stopped', fitScore };
  }
  if ((powerAction === 'shutdown' || powerAction === 'reboot') && guest.status === 'paused') {
    return { disabled: true, disabledReason: 'Guest is paused', fitScore };
  }

  return { disabled: false, fitScore };
}

function buildPowerActionItem(
  guest: GuestSummary,
  powerAction: PowerAction,
  readOnly: boolean,
): { item: CommandItem; fitScore: number } {
  const name = guestDisplayName(guest);
  const typeLabel = formatGuestTypeLabel(guest.type);
  const state = evaluatePowerState(guest, powerAction, readOnly);

  return {
    fitScore: state.fitScore,
    item: {
      id: `action-${powerAction}-${guest.id}`,
      group: 'Actions',
      label: `${formatActionLabel(powerAction)} ${name} (#${guest.vmid})`,
      subtitle: `${guest.node} · ${typeLabel} · ${guest.status}`,
      badge: powerAction,
      disabled: state.disabled,
      disabledReason: state.disabledReason,
      action: { kind: 'power', guest, powerAction },
    },
  };
}

function buildTabActionItem(
  guest: GuestSummary,
  tab: Extract<GuestDetailTab, 'snapshots' | 'backups'>,
): CommandItem {
  const name = guestDisplayName(guest);
  const typeLabel = formatGuestTypeLabel(guest.type);
  const tabLabel = tab === 'snapshots' ? 'Snapshots' : 'Backups';

  return {
    id: `action-tab-${tab}-${guest.id}`,
    group: 'Actions',
    label: `${tabLabel}: ${name} (#${guest.vmid})`,
    subtitle: `${guest.node} · ${typeLabel} · ${guest.status}`,
    badge: tab,
    action: { kind: 'open_guest', guest, tab },
  };
}

/**
 * Filters, ranks, and caps command palette items for the given query string.
 */
export function filterCommands(
  query: string,
  guests: GuestSummary[],
  readOnly: boolean,
  currentTheme: ThemeMode,
): CommandItem[] {
  const collapsed = query.trim().toLowerCase().replace(/\s+/g, ' ');
  const sortedGuests = [...guests].sort(compareGuests);
  const staticItems = buildStaticCommands(currentTheme);

  if (collapsed === '') {
    const navItems = staticItems.filter((item) => item.group === 'Navigation');
    const guestItems = sortedGuests.slice(0, MAX_EMPTY_GUESTS).map(buildGuestOpenItem);
    const appearanceItems = staticItems.filter((item) => item.group === 'Appearance');
    const accountItems = staticItems.filter((item) => item.group === 'Account');
    return [...navItems, ...guestItems, ...appearanceItems, ...accountItems].slice(0, MAX_RESULTS);
  }

  const verbMatch = matchVerbPrefix(collapsed);
  if (verbMatch) {
    const { spec, targetTokens, restQuery } = verbMatch;

    const matchedGuests = sortedGuests
      .map((guest) => {
        const score = scoreGuestMatch(guest, targetTokens, restQuery);
        return score === null ? null : { guest, score };
      })
      .filter((entry): entry is { guest: GuestSummary; score: number } => entry !== null);

    let actionItems: CommandItem[] = [];

    if (spec.kind === 'power') {
      const powerEntries = matchedGuests
        .filter(({ guest }) => !guest.template)
        .map(({ guest, score }) => {
          const built = buildPowerActionItem(guest, spec.powerAction, readOnly);
          return {
            guest,
            score,
            fitScore: built.fitScore,
            disabled: Boolean(built.item.disabled),
            item: built.item,
          };
        })
        .sort((a, b) => {
          if (a.disabled !== b.disabled) {
            return a.disabled ? 1 : -1;
          }
          if (a.fitScore !== b.fitScore) {
            return b.fitScore - a.fitScore;
          }
          if (a.score !== b.score) {
            return b.score - a.score;
          }
          return compareGuests(a.guest, b.guest);
        });

      actionItems = powerEntries.slice(0, MAX_VERB_ACTIONS).map((entry) => entry.item);
    } else {
      const tabEntries = [...matchedGuests].sort(
        (a, b) => b.score - a.score || compareGuests(a.guest, b.guest),
      );
      actionItems = tabEntries
        .slice(0, MAX_VERB_ACTIONS)
        .map(({ guest }) => buildTabActionItem(guest, spec.tab));
    }

    const remainingSlots = Math.max(0, MAX_RESULTS - actionItems.length);
    const guestJumpItems = [...matchedGuests]
      .sort((a, b) => b.score - a.score || compareGuests(a.guest, b.guest))
      .slice(0, remainingSlots)
      .map(({ guest }) => buildGuestOpenItem(guest));

    return [...actionItems, ...guestJumpItems].slice(0, MAX_RESULTS);
  }

  const tokens = collapsed.split(' ');

  const scoredGuests = sortedGuests
    .map((guest) => {
      const score = scoreGuestMatch(guest, tokens, collapsed);
      return score === null ? null : { item: buildGuestOpenItem(guest), score, guest };
    })
    .filter(
      (entry): entry is { item: CommandItem; score: number; guest: GuestSummary } => entry !== null,
    )
    .sort((a, b) => b.score - a.score || compareGuests(a.guest, b.guest));

  const scoredStatics = staticItems
    .map((item, idx) => {
      const score = scoreStaticMatch(item, tokens, collapsed);
      return score === null ? null : { item, score, idx };
    })
    .filter((entry): entry is { item: CommandItem; score: number; idx: number } => entry !== null)
    .sort((a, b) => b.score - a.score || a.idx - b.idx);

  const grouped = new Map<CommandGroup, { bestScore: number; items: CommandItem[] }>();

  const pushScored = (item: CommandItem, score: number) => {
    const existing = grouped.get(item.group);
    if (!existing) {
      grouped.set(item.group, { bestScore: score, items: [item] });
      return;
    }
    if (score > existing.bestScore) {
      existing.bestScore = score;
    }
    existing.items.push(item);
  };

  for (const entry of scoredGuests) {
    pushScored(entry.item, entry.score);
  }
  for (const entry of scoredStatics) {
    pushScored(entry.item, entry.score);
  }

  const orderedGroups = Array.from(grouped.entries()).sort((a, b) => {
    if (a[1].bestScore !== b[1].bestScore) {
      return b[1].bestScore - a[1].bestScore;
    }
    return CANONICAL_GROUP_ORDER[a[0]] - CANONICAL_GROUP_ORDER[b[0]];
  });

  const results: CommandItem[] = [];
  for (const [, bucket] of orderedGroups) {
    for (const item of bucket.items) {
      if (results.length >= MAX_RESULTS) {
        return results;
      }
      results.push(item);
    }
  }

  return results;
}
