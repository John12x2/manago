import assert from 'node:assert/strict';
import test from 'node:test';
import { buildCommandItems, filterCommands } from './commands.ts';
import type { GuestSummary } from './types.ts';

function makeGuest(overrides: Partial<GuestSummary> = {}): GuestSummary {
  return {
    id: 'pve1/qemu/100',
    vmid: 100,
    node: 'pve1',
    type: 'qemu',
    name: 'debian-web',
    status: 'running',
    cpu: 0.12,
    max_cpu: 2,
    mem: 512 * 1024 * 1024,
    max_mem: 2048 * 1024 * 1024,
    disk: 8 * 1024 * 1024 * 1024,
    max_disk: 32 * 1024 * 1024 * 1024,
    uptime: 3600,
    tags: ['prod', 'web'],
    template: false,
    lock: '',
    ...overrides,
  };
}

const SAMPLE_GUESTS: GuestSummary[] = [
  makeGuest({
    id: 'pve1/lxc/200',
    vmid: 200,
    node: 'pve1',
    type: 'lxc',
    name: 'pihole',
    status: 'running',
    tags: ['dns', 'infra'],
  }),
  makeGuest({
    id: 'pve2/qemu/101',
    vmid: 101,
    node: 'pve2',
    type: 'qemu',
    name: 'immich-app',
    status: 'stopped',
    tags: ['photos', 'media'],
  }),
  makeGuest({
    id: 'pve2/lxc/102',
    vmid: 102,
    node: 'pve2',
    type: 'lxc',
    name: 'vaultwarden',
    status: 'paused',
    tags: ['auth'],
  }),
  makeGuest({
    id: 'pve1/qemu/900',
    vmid: 900,
    node: 'pve1',
    type: 'qemu',
    name: 'pihole-template',
    status: 'stopped',
    tags: ['dns', 'template'],
    template: true,
  }),
];

test('buildCommandItems builds static groups and sorts guests deterministically by VMID', () => {
  const items = buildCommandItems(SAMPLE_GUESTS, false, 'dark');

  assert.equal(items.filter((i) => i.group === 'Navigation').length, 4);
  assert.equal(items.filter((i) => i.group === 'Appearance').length, 3);
  assert.equal(items.filter((i) => i.group === 'Account').length, 1);

  const guestItems = items.filter((i) => i.group === 'Guests');
  assert.deepEqual(
    guestItems.map((i) => (i.action.kind === 'open_guest' ? i.action.guest.vmid : -1)),
    [101, 102, 200, 900],
  );

  const darkTheme = items.find((i) => i.id === 'theme-dark');
  assert.equal(darkTheme?.badge, 'Active');
  assert.equal(items.find((i) => i.id === 'theme-light')?.badge, undefined);
});

test('filterCommands with empty query returns ordered groups capped at 24 items', () => {
  const manyGuests = Array.from({ length: 30 }, (_, idx) =>
    makeGuest({
      id: `pve1/qemu/${100 + idx}`,
      vmid: 100 + idx,
      name: `guest-${100 + idx}`,
    }),
  );

  const results = filterCommands('   ', manyGuests, false, 'system');
  assert.ok(results.length <= 24);
  assert.equal(results.length, 20); // 4 Nav + 12 Guests + 3 Appearance + 1 Account

  const groupsSeen: string[] = [];
  for (const item of results) {
    if (groupsSeen[groupsSeen.length - 1] !== item.group) {
      groupsSeen.push(item.group);
    }
  }
  assert.deepEqual(groupsSeen, ['Navigation', 'Guests', 'Appearance', 'Account']);
  assert.equal(results.filter((i) => i.group === 'Guests').length, 12);
});

test('filterCommands matches guests by name, VMID, node, tag, and multi-token queries', () => {
  const byName = filterCommands('pihole', SAMPLE_GUESTS, false, 'system');
  assert.ok(byName.some((i) => i.group === 'Guests' && i.label.includes('pihole (#200)')));

  const byVmid = filterCommands('101', SAMPLE_GUESTS, false, 'system');
  assert.equal(byVmid[0]?.group, 'Guests');
  assert.equal(byVmid[0]?.action.kind, 'open_guest');
  if (byVmid[0]?.action.kind === 'open_guest') {
    assert.equal(byVmid[0].action.guest.vmid, 101);
  }

  const byNodeAndType = filterCommands('pve2 lxc', SAMPLE_GUESTS, false, 'system');
  assert.equal(byNodeAndType.length, 1);
  assert.ok(byNodeAndType[0].label.includes('vaultwarden (#102)'));

  const byTag = filterCommands('photos', SAMPLE_GUESTS, false, 'system');
  assert.equal(byTag.length, 1);
  assert.ok(byTag[0].label.includes('immich-app (#101)'));
});

test('filterCommands ranks exact and prefix VMID/name matches ahead of partial matches', () => {
  const guests = [
    makeGuest({ id: 'pve1/qemu/1010', vmid: 1010, name: 'app-1010' }),
    makeGuest({ id: 'pve1/qemu/101', vmid: 101, name: 'app-101' }),
    makeGuest({ id: 'pve1/qemu/2101', vmid: 2101, name: 'proxy' }),
  ];

  const results = filterCommands('101', guests, false, 'system');
  assert.equal(results[0]?.action.kind, 'open_guest');
  if (results[0]?.action.kind === 'open_guest') {
    assert.equal(results[0].action.guest.vmid, 101);
  }
});

test('filterCommands handles power action phrases and includes guest jump items below', () => {
  const restartRes = filterCommands('restart pihole', SAMPLE_GUESTS, false, 'system');
  assert.equal(restartRes[0]?.group, 'Actions');
  assert.equal(restartRes[0]?.badge, 'reboot');
  assert.equal(restartRes[0]?.disabled, false);
  assert.deepEqual(
    restartRes[0]?.action.kind === 'power' ? restartRes[0].action.powerAction : null,
    'reboot',
  );
  // Template pihole-template (#900) must be excluded from power Actions
  assert.equal(
    restartRes.filter((i) => i.group === 'Actions').length,
    1,
  );
  // Guest jump items still appear below Actions
  assert.ok(restartRes.some((i) => i.group === 'Guests' && i.label.includes('pihole (#200)')));

  const startRes = filterCommands('start 101', SAMPLE_GUESTS, false, 'system');
  assert.equal(startRes[0]?.group, 'Actions');
  assert.equal(startRes[0]?.badge, 'start');
  assert.equal(startRes[0]?.disabled, false);

  const stopRes = filterCommands('stop pihole', SAMPLE_GUESTS, false, 'system');
  assert.equal(stopRes[0]?.group, 'Actions');
  assert.equal(stopRes[0]?.badge, 'stop');
  assert.equal(stopRes[0]?.disabled, false);

  const forceStopRes = filterCommands('force-stop pihole', SAMPLE_GUESTS, false, 'system');
  assert.equal(forceStopRes[0]?.group, 'Actions');
  assert.equal(forceStopRes[0]?.badge, 'stop');

  const shutdownRes = filterCommands('shutdown pihole', SAMPLE_GUESTS, false, 'system');
  assert.equal(shutdownRes[0]?.group, 'Actions');
  assert.equal(shutdownRes[0]?.badge, 'shutdown');
  assert.equal(shutdownRes[0]?.disabled, false);

  const shutDownPhraseRes = filterCommands('shut down pihole', SAMPLE_GUESTS, false, 'system');
  assert.equal(shutDownPhraseRes[0]?.group, 'Actions');
  assert.equal(shutDownPhraseRes[0]?.badge, 'shutdown');
});

test('filterCommands handles snapshot and backup tab phrases including templates', () => {
  const snapsRes = filterCommands('snapshots pihole', SAMPLE_GUESTS, false, 'system');
  const snapActions = snapsRes.filter((i) => i.group === 'Actions');
  assert.equal(snapActions.length, 2); // pihole (#200) and pihole-template (#900)
  assert.deepEqual(snapActions[0]?.action, {
    kind: 'open_guest',
    guest: SAMPLE_GUESTS[0],
    tab: 'snapshots',
  });
  assert.equal(snapActions[0]?.badge, 'snapshots');

  const backupsRes = filterCommands('backups 101', SAMPLE_GUESTS, false, 'system');
  assert.equal(backupsRes[0]?.group, 'Actions');
  assert.equal(backupsRes[0]?.badge, 'backups');
  assert.deepEqual(backupsRes[0]?.action, {
    kind: 'open_guest',
    guest: SAMPLE_GUESTS[1],
    tab: 'backups',
  });
});

test('filterCommands in readOnly mode disables power actions while keeping navigation and tab jumps enabled', () => {
  const powerRes = filterCommands('restart pihole', SAMPLE_GUESTS, true, 'system');
  assert.equal(powerRes[0]?.group, 'Actions');
  assert.equal(powerRes[0]?.disabled, true);
  assert.equal(powerRes[0]?.disabledReason, 'Read-only mode');

  const guestJump = powerRes.find((i) => i.group === 'Guests');
  assert.ok(guestJump);
  assert.ok(!guestJump.disabled);

  const snapRes = filterCommands('snapshots pihole', SAMPLE_GUESTS, true, 'system');
  assert.equal(snapRes[0]?.group, 'Actions');
  assert.ok(!snapRes[0]?.disabled);

  const backupRes = filterCommands('backups 101', SAMPLE_GUESTS, true, 'system');
  assert.equal(backupRes[0]?.group, 'Actions');
  assert.ok(!backupRes[0]?.disabled);

  const navRes = filterCommands('settings', SAMPLE_GUESTS, true, 'system');
  assert.equal(navRes[0]?.group, 'Navigation');
  assert.ok(!navRes[0]?.disabled);
});

test('filterCommands enforces running/stopped/paused guards on power actions', () => {
  const startRunning = filterCommands('start pihole', SAMPLE_GUESTS, false, 'system');
  assert.equal(startRunning[0]?.group, 'Actions');
  assert.equal(startRunning[0]?.disabled, true);
  assert.equal(startRunning[0]?.disabledReason, 'Already running');

  const shutdownStopped = filterCommands('shutdown 101', SAMPLE_GUESTS, false, 'system');
  assert.equal(shutdownStopped[0]?.group, 'Actions');
  assert.equal(shutdownStopped[0]?.disabled, true);
  assert.equal(shutdownStopped[0]?.disabledReason, 'Guest is stopped');

  const rebootStopped = filterCommands('reboot 101', SAMPLE_GUESTS, false, 'system');
  assert.equal(rebootStopped[0]?.disabled, true);
  assert.equal(rebootStopped[0]?.disabledReason, 'Guest is stopped');

  const stopStopped = filterCommands('stop 101', SAMPLE_GUESTS, false, 'system');
  assert.equal(stopStopped[0]?.disabled, true);
  assert.equal(stopStopped[0]?.disabledReason, 'Guest is stopped');

  const stopPaused = filterCommands('stop 102', SAMPLE_GUESTS, false, 'system');
  assert.equal(stopPaused[0]?.disabled, false);

  const shutdownPaused = filterCommands('shutdown 102', SAMPLE_GUESTS, false, 'system');
  assert.equal(shutdownPaused[0]?.disabled, true);
  assert.equal(shutdownPaused[0]?.disabledReason, 'Guest is paused');
});

test('filterCommands caps results at 24 for large guest lists', () => {
  const manyGuests = Array.from({ length: 40 }, (_, idx) =>
    makeGuest({
      id: `pve1/qemu/${100 + idx}`,
      vmid: 100 + idx,
      name: `web-${100 + idx}`,
      status: 'running',
    }),
  );

  const generalRes = filterCommands('web', manyGuests, false, 'system');
  assert.equal(generalRes.length, 24);

  const verbRes = filterCommands('reboot web', manyGuests, false, 'system');
  assert.equal(verbRes.length, 24);
});
