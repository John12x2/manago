import assert from 'node:assert/strict';
import test from 'node:test';
import {
  actionRequiresConfirmation,
  collectTags,
  defaultFilterState,
  filterAndSortGuests,
  formatActionLabel,
  formatBackupModeLabel,
  formatBackupVolidName,
  formatByteRate,
  formatBytes,
  formatChartTime,
  formatOSType,
  formatPercent,
  formatRelativeTime,
  formatTaskDuration,
  formatTaskType,
  formatUnixTimestamp,
  formatUptime,
  hasActiveFilters,
  isValidSnapshotName,
  parseFilterState,
  serializeFilterState,
} from './format.ts';
import type { BackupMode, FilterState, GuestStatus, GuestSummary, PowerAction } from './types.ts';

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

test('actionRequiresConfirmation only exempts start', () => {
  assert.equal(actionRequiresConfirmation('start'), false);
  assert.equal(actionRequiresConfirmation('shutdown'), true);
  assert.equal(actionRequiresConfirmation('reboot'), true);
  assert.equal(actionRequiresConfirmation('stop'), true);
});

test('formatActionLabel maps all power actions to display labels', () => {
  const cases: Array<[PowerAction, string]> = [
    ['start', 'Start'],
    ['shutdown', 'Shutdown'],
    ['reboot', 'Reboot'],
    ['stop', 'Force Stop'],
  ];
  for (const [action, expected] of cases) {
    assert.equal(formatActionLabel(action), expected);
  }
});

test('formatTaskType maps known Proxmox task types and falls back cleanly', () => {
  const known: Array<[string, string]> = [
    ['qmstart', 'Start VM'],
    ['qmshutdown', 'Shutdown VM'],
    ['qmstop', 'Force stop VM'],
    ['qmreboot', 'Reboot VM'],
    ['vzstart', 'Start LXC'],
    ['vzshutdown', 'Shutdown LXC'],
    ['vzstop', 'Force stop LXC'],
    ['vzreboot', 'Reboot LXC'],
    ['vzdump', 'Backup'],
    ['qmsnapshot', 'Create snapshot'],
    ['qmrollback', 'Rollback snapshot'],
    ['qmdelsnapshot', 'Delete snapshot'],
    ['vzsnapshot', 'Create snapshot'],
    ['vzrollback', 'Rollback snapshot'],
    ['vzdelsnapshot', 'Delete snapshot'],
  ];
  for (const [type, expected] of known) {
    assert.equal(formatTaskType(type), expected);
  }

  assert.equal(formatTaskType('qmclone'), 'qmclone');
  assert.equal(formatTaskType(''), 'Task');
  assert.equal(formatTaskType('toString'), 'toString');
});

test('formatTaskDuration handles completed, running, sub-second, and edge cases', () => {
  assert.equal(formatTaskDuration(0, 1000), '—');
  assert.equal(formatTaskDuration(-5, 1000), '—');
  assert.equal(formatTaskDuration(Number.NaN, 1000), '—');

  // Completed tasks (< 1s, seconds, minutes, hours)
  assert.equal(formatTaskDuration(1000, 1000), '< 1s');
  assert.equal(formatTaskDuration(1000, 1000.4), '< 1s');
  assert.equal(formatTaskDuration(1010, 1000), '< 1s');
  assert.equal(formatTaskDuration(1000, 1012), '12s');
  assert.equal(formatTaskDuration(1000, 1000 + 2 * 60 + 5), '2m 5s');
  assert.equal(formatTaskDuration(1000, 1000 + 1 * 3600 + 4 * 60 + 9), '1h 4m');

  // Running tasks (endSec = 0 uses nowSec)
  assert.equal(formatTaskDuration(2000, 0, 2045), '45s');
  assert.equal(formatTaskDuration(2000, 0, 2000), '< 1s');
  assert.equal(formatTaskDuration(2000, 0, 2000 + 3 * 60 + 20), '3m 20s');
});

test('formatUnixTimestamp formats valid Unix seconds and handles non-positive/invalid values', () => {
  assert.equal(formatUnixTimestamp(0), '—');
  assert.equal(formatUnixTimestamp(-100), '—');
  assert.equal(formatUnixTimestamp(Number.NaN), '—');
  assert.equal(formatUnixTimestamp(Number.POSITIVE_INFINITY), '—');

  const sample = 1765454400; // 2025-12-11T12:00:00Z
  assert.equal(formatUnixTimestamp(sample), new Date(sample * 1000).toLocaleString());
});

test('formatByteRate formats IEC throughput rates and clamps invalid values', () => {
  assert.equal(formatByteRate(0), '0 B/s');
  assert.equal(formatByteRate(-128), '0 B/s');
  assert.equal(formatByteRate(Number.NaN), '0 B/s');
  assert.equal(formatByteRate(Number.POSITIVE_INFINITY), '0 B/s');
  assert.equal(formatByteRate(512), '512 B/s');
  assert.equal(formatByteRate(1536), '1.5 KiB/s');
  assert.equal(formatByteRate(1.4 * 1024 * 1024), '1.4 MiB/s');
  assert.equal(formatByteRate(2 * 1024 * 1024 * 1024), '2 GiB/s');
});

test('formatOSType maps known Proxmox OS codes and falls back safely', () => {
  const known: Array<[string, string]> = [
    ['l26', 'Linux 6.x / 2.6+'],
    ['l24', 'Linux 2.4'],
    ['win11', 'Windows 11'],
    ['win10', 'Windows 10'],
    ['debian', 'Debian'],
    ['ubuntu', 'Ubuntu'],
    ['alpine', 'Alpine Linux'],
    ['archlinux', 'Arch Linux'],
    ['centos', 'CentOS'],
    ['rocky', 'Rocky Linux'],
    ['fedora', 'Fedora'],
    ['nixos', 'NixOS'],
    ['other', 'Other'],
  ];
  for (const [raw, expected] of known) {
    assert.equal(formatOSType(raw), expected);
  }

  assert.equal(formatOSType(''), '—');
  assert.equal(formatOSType('   '), '—');
  assert.equal(formatOSType('freebsd'), 'freebsd');
  assert.equal(formatOSType('toString'), 'toString');
});

test('formatChartTime formats valid Unix seconds as 24-hour HH:MM and handles invalid values', () => {
  assert.equal(formatChartTime(0, 'hour'), '—');
  assert.equal(formatChartTime(-10, 'day'), '—');
  assert.equal(formatChartTime(Number.NaN, 'hour'), '—');
  assert.equal(formatChartTime(Number.POSITIVE_INFINITY, 'day'), '—');

  const sampleDate = new Date(2026, 5, 15, 7, 5, 0);
  const sampleSec = Math.floor(sampleDate.getTime() / 1000);
  assert.equal(formatChartTime(sampleSec, 'hour'), '07:05');

  const eveningDate = new Date(2026, 5, 15, 21, 45, 0);
  const eveningSec = Math.floor(eveningDate.getTime() / 1000);
  assert.equal(formatChartTime(eveningSec, 'day'), '21:45');
});

test('isValidSnapshotName enforces server naming rules and rejects reserved current', () => {
  assert.equal(isValidSnapshotName('a'), true);
  assert.equal(isValidSnapshotName('pre-upgrade_01'), true);
  assert.equal(isValidSnapshotName('S' + 'a'.repeat(39)), true);

  assert.equal(isValidSnapshotName(''), false);
  assert.equal(isValidSnapshotName('   '), false);
  assert.equal(isValidSnapshotName('1snap'), false);
  assert.equal(isValidSnapshotName('-snap'), false);
  assert.equal(isValidSnapshotName('_snap'), false);
  assert.equal(isValidSnapshotName(' snap'), false);
  assert.equal(isValidSnapshotName('snap '), false);
  assert.equal(isValidSnapshotName('snap.1'), false);
  assert.equal(isValidSnapshotName('snap/1'), false);
  assert.equal(isValidSnapshotName('S' + 'a'.repeat(40)), false);

  assert.equal(isValidSnapshotName('current'), false);
  assert.equal(isValidSnapshotName('Current'), false);
  assert.equal(isValidSnapshotName('CURRENT'), false);
});

test('formatBackupVolidName extracts clean archive filename or returns em dash', () => {
  assert.equal(formatBackupVolidName(''), '—');
  assert.equal(formatBackupVolidName('   '), '—');
  assert.equal(formatBackupVolidName('local:backup/'), '—');
  assert.equal(formatBackupVolidName('local:'), '—');
  assert.equal(
    formatBackupVolidName('local:backup/vzdump-qemu-100-2026.vma.zst'),
    'vzdump-qemu-100-2026.vma.zst',
  );
  assert.equal(
    formatBackupVolidName('nas-backup:vzdump-lxc-102-2026.tar.zst'),
    'vzdump-lxc-102-2026.tar.zst',
  );
  assert.equal(formatBackupVolidName('vzdump-qemu-100.vma'), 'vzdump-qemu-100.vma');
  assert.equal(
    formatBackupVolidName('pbs:backup/vm/100/2026-12-17T00:00:00Z'),
    '2026-12-17T00:00:00Z',
  );
});

test('formatBackupModeLabel maps all backup modes to display labels', () => {
  const cases: Array<[BackupMode, string]> = [
    ['snapshot', 'Snapshot'],
    ['suspend', 'Suspend'],
    ['stop', 'Stop'],
  ];
  for (const [mode, expected] of cases) {
    assert.equal(formatBackupModeLabel(mode), expected);
  }
});
