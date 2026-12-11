import assert from 'node:assert/strict';
import test from 'node:test';
import {
  collectTags,
  defaultFilterState,
  filterAndSortGuests,
  formatBytes,
  formatPercent,
  formatRelativeTime,
  formatUptime,
  hasActiveFilters,
  parseFilterState,
  serializeFilterState,
} from './format.ts';
import type { FilterState, GuestStatus, GuestSummary } from './types.ts';

function makeGuest(overrides: Partial<GuestSummary> = {}): GuestSummary {
  return {
    id: 'qemu/100',
    vmid: 100,
    node: 'pve1',
    type: 'qemu',
    name: 'ubuntu-vm',
    status: 'running',
    cpu: 0.1,
    max_cpu: 2,
    mem: 512 * 1024 * 1024,
    max_mem: 1024 * 1024 * 1024,
    disk: 10 * 1024 * 1024 * 1024,
    max_disk: 32 * 1024 * 1024 * 1024,
    uptime: 3600,
    tags: [],
    template: false,
    lock: '',
    ...overrides,
  };
}

test('formatBytes formats binary units and edge cases', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(-512), '0 B');
  assert.equal(formatBytes(Number.NaN), '0 B');
  assert.equal(formatBytes(Number.POSITIVE_INFINITY), '0 B');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(1024), '1 KiB');
  assert.equal(formatBytes(1536), '1.5 KiB');
  assert.equal(formatBytes(256 * 1024 * 1024), '256 MiB');
  assert.equal(formatBytes(4.5 * 1024 * 1024 * 1024), '4.5 GiB');
  assert.equal(formatBytes(2 * 1024 * 1024 * 1024 * 1024), '2 TiB');
});

test('formatPercent formats 0..1 ratios and clamps negatives/non-finite', () => {
  assert.equal(formatPercent(0), '0.0%');
  assert.equal(formatPercent(-0.25), '0.0%');
  assert.equal(formatPercent(Number.NaN), '0.0%');
  assert.equal(formatPercent(0.0842), '8.4%');
  assert.equal(formatPercent(1), '100.0%');
});

test('formatUptime formats durations and handles stopped/zero', () => {
  assert.equal(formatUptime(0), '—');
  assert.equal(formatUptime(-10), '—');
  assert.equal(formatUptime(500, 'stopped'), '—');
  assert.equal(formatUptime(45, 'running'), '45s');
  assert.equal(formatUptime(5 * 60 + 10), '5m 10s');
  assert.equal(formatUptime(3 * 3600 + 12 * 60), '3h 12m');
  assert.equal(formatUptime(2 * 86400 + 4 * 3600 + 30), '2d 4h');
});

test('formatRelativeTime handles null, invalid, and relative buckets', () => {
  const now = Date.parse('2026-12-11T12:00:00Z');
  assert.equal(formatRelativeTime(null, now), 'never');
  assert.equal(formatRelativeTime('not-a-date', now), 'never');
  assert.equal(formatRelativeTime('2026-12-11T11:59:58Z', now), 'just now');
  assert.equal(formatRelativeTime('2026-12-11T11:59:48Z', now), '12s ago');
  assert.equal(formatRelativeTime('2026-12-11T11:57:00Z', now), '3m ago');
  assert.equal(formatRelativeTime('2026-12-11T10:00:00Z', now), '2h ago');
  assert.equal(formatRelativeTime('2026-12-08T12:00:00Z', now), '3d ago');
});

test('parseFilterState and serializeFilterState round-trip and reject invalid values', () => {
  const defaults = defaultFilterState();
  assert.equal(serializeFilterState(defaults), '');
  assert.deepEqual(parseFilterState(''), defaults);

  const custom: FilterState = {
    q: 'pihole',
    type: 'lxc',
    status: 'running',
    tag: 'infra',
    sort: 'cpu',
    dir: 'desc',
    view: 'table',
  };
  const query = serializeFilterState(custom);
  assert.equal(query.startsWith('?'), true);
  assert.deepEqual(parseFilterState(query), custom);

  const invalid = parseFilterState(
    '?q=web&type=docker&status=crashed&tag=prod&sort=disk&dir=sideways&view=grid',
  );
  assert.deepEqual(invalid, {
    q: 'web',
    type: 'all',
    status: 'all',
    tag: 'prod',
    sort: 'vmid',
    dir: 'asc',
    view: 'cards',
  });
});

test('hasActiveFilters detects non-default search/filter fields only', () => {
  const base = defaultFilterState();
  assert.equal(hasActiveFilters(base), false);
  assert.equal(hasActiveFilters({ ...base, sort: 'name', dir: 'desc', view: 'table' }), false);
  assert.equal(hasActiveFilters({ ...base, q: '   ' }), false);
  assert.equal(hasActiveFilters({ ...base, q: 'dns' }), true);
  assert.equal(hasActiveFilters({ ...base, type: 'qemu' }), true);
  assert.equal(hasActiveFilters({ ...base, status: 'paused' }), true);
  assert.equal(hasActiveFilters({ ...base, tag: 'media' }), true);
});

test('collectTags returns unique sorted tags', () => {
  const guests = [
    makeGuest({ vmid: 100, tags: ['prod', 'dns', ''] }),
    makeGuest({ vmid: 101, tags: ['alpha', 'prod', 'media'] }),
    makeGuest({ vmid: 102, tags: [] }),
  ];
  assert.deepEqual(collectTags(guests), ['alpha', 'dns', 'media', 'prod']);
});

test('filterAndSortGuests combines filters and matches name, vmid, node, and tag', () => {
  const guests = [
    makeGuest({ vmid: 101, name: 'pihole', node: 'pve1', type: 'lxc', status: 'running', tags: ['dns', 'core'] }),
    makeGuest({ vmid: 102, name: 'truenas', node: 'pve2', type: 'qemu', status: 'running', tags: ['storage'] }),
    makeGuest({ vmid: 103, name: 'jellyfin', node: 'pve1', type: 'lxc', status: 'stopped', tags: ['media'] }),
    makeGuest({ vmid: 104, name: 'plex', node: 'pve2', type: 'lxc', status: 'running', tags: ['media'] }),
  ];

  // Combined type + status + tag
  const filtered = filterAndSortGuests(guests, {
    ...defaultFilterState(),
    type: 'lxc',
    status: 'running',
    tag: 'media',
  });
  assert.deepEqual(
    filtered.map((g) => g.vmid),
    [104],
  );

  // Query matching by VMID, node, and tag (case-insensitive, trimmed)
  assert.deepEqual(
    filterAndSortGuests(guests, { ...defaultFilterState(), q: ' 102 ' }).map((g) => g.vmid),
    [102],
  );
  assert.deepEqual(
    filterAndSortGuests(guests, { ...defaultFilterState(), q: 'PVE2' }).map((g) => g.vmid),
    [102, 104],
  );
  assert.deepEqual(
    filterAndSortGuests(guests, { ...defaultFilterState(), q: 'CORE' }).map((g) => g.vmid),
    [101],
  );
});

test('filterAndSortGuests sorts by all 4 fields asc/desc with deterministic vmid tie-breaker', () => {
  const guests = [
    makeGuest({ vmid: 203, name: 'charlie', cpu: 0.25, mem: 256, max_mem: 1024 }),
    makeGuest({ vmid: 201, name: 'alpha', cpu: 0.25, mem: 512, max_mem: 1024 }),
    makeGuest({ vmid: 202, name: 'Bravo', cpu: 0.75, mem: 128, max_mem: 1024 }),
    makeGuest({ vmid: 204, name: 'delta', cpu: 0.05, mem: 0, max_mem: 0 }),
  ];

  const sortIds = (sort: FilterState['sort'], dir: FilterState['dir']) =>
    filterAndSortGuests(guests, { ...defaultFilterState(), sort, dir }).map((g) => g.vmid);

  assert.deepEqual(sortIds('vmid', 'asc'), [201, 202, 203, 204]);
  assert.deepEqual(sortIds('vmid', 'desc'), [204, 203, 202, 201]);

  assert.deepEqual(sortIds('name', 'asc'), [201, 202, 203, 204]);
  assert.deepEqual(sortIds('name', 'desc'), [204, 203, 202, 201]);

  // cpu tie between 201 and 203 (both 0.25) always breaks by vmid asc
  assert.deepEqual(sortIds('cpu', 'asc'), [204, 201, 203, 202]);
  assert.deepEqual(sortIds('cpu', 'desc'), [202, 201, 203, 204]);

  // ram ratios: 204=0 (max_mem=0), 202=0.125, 203=0.25, 201=0.5
  assert.deepEqual(sortIds('ram', 'asc'), [204, 202, 203, 201]);
  assert.deepEqual(sortIds('ram', 'desc'), [201, 203, 202, 204]);
});

test('filterAndSortGuests handles 30 guests cleanly', () => {
  const statuses: GuestStatus[] = ['running', 'stopped', 'paused'];
  const guests: GuestSummary[] = Array.from({ length: 30 }, (_, i) => {
    const vmid = 100 + i;
    return makeGuest({
      id: `${i % 2 === 0 ? 'qemu' : 'lxc'}/${vmid}`,
      vmid,
      node: i % 3 === 0 ? 'pve1' : 'pve2',
      type: i % 2 === 0 ? 'qemu' : 'lxc',
      name: `guest-${String(30 - i).padStart(2, '0')}`,
      status: statuses[i % 3],
      cpu: (i % 10) * 0.08,
      mem: (i + 1) * 64 * 1024 * 1024,
      max_mem: 4096 * 1024 * 1024,
      tags: i % 5 === 0 ? ['critical', 'infra'] : ['lab'],
    });
  });

  const result = filterAndSortGuests(guests, {
    q: 'guest',
    type: 'qemu',
    status: 'running',
    tag: 'critical',
    sort: 'ram',
    dir: 'desc',
    view: 'table',
  });

  // Matches indices divisible by 2 (qemu), 3 (running), and 5 (critical) => multiples of 30: index 0
  assert.deepEqual(
    result.map((g) => g.vmid),
    [100],
  );

  const allSortedByName = filterAndSortGuests(guests, {
    ...defaultFilterState(),
    sort: 'name',
    dir: 'asc',
  });
  assert.equal(allSortedByName.length, 30);
  assert.equal(allSortedByName[0].name, 'guest-01');
  assert.equal(allSortedByName[29].name, 'guest-30');
});
