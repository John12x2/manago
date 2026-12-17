import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildGuestPath,
  buildProxmoxGuestUrl,
  buildSettingsPath,
  parseAppRoute,
} from './routes.ts';

test('parseAppRoute parses valid guest routes and tab query params', () => {
  assert.deepEqual(parseAppRoute('/guests/pve1/qemu/100', ''), {
    kind: 'guest',
    node: 'pve1',
    type: 'qemu',
    vmid: 100,
    tab: 'overview',
  });

  assert.deepEqual(parseAppRoute('/guests/Node-01/lxc/999999999', '?tab=tasks'), {
    kind: 'guest',
    node: 'Node-01',
    type: 'lxc',
    vmid: 999999999,
    tab: 'tasks',
  });

  assert.deepEqual(parseAppRoute('/guests/pve1/qemu/100', '?tab=snapshots'), {
    kind: 'guest',
    node: 'pve1',
    type: 'qemu',
    vmid: 100,
    tab: 'snapshots',
  });

  assert.deepEqual(parseAppRoute('/guests/pve1/lxc/102', '?tab=backups'), {
    kind: 'guest',
    node: 'pve1',
    type: 'lxc',
    vmid: 102,
    tab: 'backups',
  });

  assert.deepEqual(parseAppRoute('/guests/a/qemu/105', '?tab=overview'), {
    kind: 'guest',
    node: 'a',
    type: 'qemu',
    vmid: 105,
    tab: 'overview',
  });

  // Unknown tab defaults cleanly to overview
  assert.deepEqual(parseAppRoute('/guests/pve2/lxc/200', '?tab=console'), {
    kind: 'guest',
    node: 'pve2',
    type: 'lxc',
    vmid: 200,
    tab: 'overview',
  });

  // 63-character node name (max valid length)
  const maxNode = 'p' + 'a'.repeat(61) + '1';
  assert.equal(maxNode.length, 63);
  assert.deepEqual(parseAppRoute(`/guests/${maxNode}/qemu/100`, ''), {
    kind: 'guest',
    node: maxNode,
    type: 'qemu',
    vmid: 100,
    tab: 'overview',
  });
});

test('parseAppRoute falls back to dashboard for /, unknown paths, and invalid params', () => {
  const invalidCases: Array<[string, string]> = [
    ['/', ''],
    ['/unknown', ''],
    ['/guests', ''],
    ['/guests/pve1/qemu', ''],
    ['/guests/pve1/qemu/100/extra', ''],
    ['/guests/pve1/qemu/100/', ''],
    ['/guests/-pve1/qemu/100', ''],
    ['/guests/pve1-/qemu/100', ''],
    ['/guests/pve_1/qemu/100', ''],
    ['/guests/pve.1/qemu/100', ''],
    [`/guests/${'a'.repeat(64)}/qemu/100`, ''],
    ['/guests/pve1/docker/100', ''],
    ['/guests/pve1/QEMU/100', ''],
    ['/guests/pve1/qemu/99', ''],
    ['/guests/pve1/qemu/0100', ''],
    ['/guests/pve1/qemu/1000000000', ''],
    ['/guests/pve1/qemu/100.5', ''],
    ['/guests/pve1/qemu/-100', ''],
    ['/guests/pve1/qemu/abc', ''],
    ['/settings/foo', ''],
  ];

  for (const [pathname, search] of invalidCases) {
    assert.deepEqual(parseAppRoute(pathname, search), { kind: 'dashboard' }, pathname);
  }
});

test('parseAppRoute parses /settings routes and buildSettingsPath returns /settings', () => {
  assert.deepEqual(parseAppRoute('/settings', ''), { kind: 'settings' });
  assert.deepEqual(parseAppRoute('/settings/', ''), { kind: 'settings' });
  assert.deepEqual(parseAppRoute('/settings', '?foo=bar'), { kind: 'settings' });
  assert.equal(buildSettingsPath(), '/settings');
});

test('buildGuestPath constructs encoded paths and handles optional tab', () => {
  assert.equal(buildGuestPath('pve1', 'qemu', 100), '/guests/pve1/qemu/100');
  assert.equal(buildGuestPath('pve1', 'qemu', 100, 'overview'), '/guests/pve1/qemu/100');
  assert.equal(buildGuestPath('pve1', 'qemu', 100, 'snapshots'), '/guests/pve1/qemu/100?tab=snapshots');
  assert.equal(buildGuestPath('pve1', 'lxc', 102, 'backups'), '/guests/pve1/lxc/102?tab=backups');
  assert.equal(buildGuestPath('pve1', 'lxc', 202, 'tasks'), '/guests/pve1/lxc/202?tab=tasks');
  assert.equal(buildGuestPath('node/1', 'qemu', 101), '/guests/node%2F1/qemu/101');
});

test('buildProxmoxGuestUrl validates scheme, strips credentials/path/query/hash, and validates target', () => {
  assert.equal(
    buildProxmoxGuestUrl('https://pve.local:8006', 'qemu', 100),
    'https://pve.local:8006/#v1:0:=qemu%2F100',
  );
  assert.equal(
    buildProxmoxGuestUrl('http://192.168.1.10:8006/', 'lxc', 105),
    'http://192.168.1.10:8006/#v1:0:=lxc%2F105',
  );

  // Strips userinfo, path, query, and hash, keeping origin only
  assert.equal(
    buildProxmoxGuestUrl(
      'https://admin:secret@pve.example.com:8006/api2/json?token=abc#section',
      'qemu',
      999999999,
    ),
    'https://pve.example.com:8006/#v1:0:=qemu%2F999999999',
  );

  // Rejects missing, malformed, or unsafe URLs
  assert.equal(buildProxmoxGuestUrl(undefined, 'qemu', 100), null);
  assert.equal(buildProxmoxGuestUrl('', 'qemu', 100), null);
  assert.equal(buildProxmoxGuestUrl('not-a-url', 'qemu', 100), null);
  assert.equal(buildProxmoxGuestUrl('javascript:alert(1)', 'qemu', 100), null);
  assert.equal(buildProxmoxGuestUrl('data:text/html,hi', 'qemu', 100), null);
  assert.equal(buildProxmoxGuestUrl('ftp://pve.local:21', 'qemu', 100), null);
  assert.equal(buildProxmoxGuestUrl('file:///etc/passwd', 'qemu', 100), null);

  // Rejects invalid type or VMID
  assert.equal(buildProxmoxGuestUrl('https://pve.local:8006', 'docker', 100), null);
  assert.equal(buildProxmoxGuestUrl('https://pve.local:8006', 'qemu', 99), null);
  assert.equal(buildProxmoxGuestUrl('https://pve.local:8006', 'qemu', 1000000000), null);
  assert.equal(buildProxmoxGuestUrl('https://pve.local:8006', 'qemu', 100.5), null);
  assert.equal(buildProxmoxGuestUrl('https://pve.local:8006', 'qemu', Number.NaN), null);
});
