import type { GuestDetailTab } from './types.ts';

export type AppRoute =
  | { kind: 'dashboard' }
  | { kind: 'settings' }
  | { kind: 'guest'; node: string; type: 'qemu' | 'lxc'; vmid: number; tab: GuestDetailTab };

const GUEST_PATH_RE = /^\/guests\/([A-Za-z0-9][A-Za-z0-9-]{0,62})\/(qemu|lxc)\/([1-9]\d{2,8})$/;
const MIN_VMID = 100;
const MAX_VMID = 999999999;

function isValidVMID(vmid: number): boolean {
  return Number.isInteger(vmid) && vmid >= MIN_VMID && vmid <= MAX_VMID;
}

/** Parses browser pathname and search query into a validated AppRoute. */
export function parseAppRoute(pathname: string, search: string): AppRoute {
  if (pathname === '/settings' || pathname === '/settings/') {
    return { kind: 'settings' };
  }

  const match = GUEST_PATH_RE.exec(pathname);
  if (!match) {
    return { kind: 'dashboard' };
  }

  const node = match[1];
  const type = match[2] as 'qemu' | 'lxc';
  const vmid = Number(match[3]);

  if (node.endsWith('-') || !isValidVMID(vmid)) {
    return { kind: 'dashboard' };
  }

  const params = new URLSearchParams(search);
  const rawTab = params.get('tab');
  const tab: GuestDetailTab =
    rawTab === 'snapshots' || rawTab === 'backups' || rawTab === 'tasks' ? rawTab : 'overview';

  return {
    kind: 'guest',
    node,
    type,
    vmid,
    tab,
  };
}

/** Builds the LabDeck settings SPA path. */
export function buildSettingsPath(): string {
  return '/settings';
}

/** Builds a LabDeck guest detail SPA path, appending ?tab=<tab> for non-overview tabs. */
export function buildGuestPath(
  node: string,
  type: string,
  vmid: number,
  tab?: GuestDetailTab,
): string {
  const base = `/guests/${encodeURIComponent(node)}/${encodeURIComponent(type)}/${vmid}`;
  if (tab === 'snapshots' || tab === 'backups' || tab === 'tasks') {
    return `${base}?tab=${tab}`;
  }
  return base;
}

/** Builds a safe external Proxmox VE deep-link URL from an origin-validated base URL. */
export function buildProxmoxGuestUrl(
  proxmoxUrl: string | undefined,
  type: string,
  vmid: number,
): string | null {
  if (!proxmoxUrl || (type !== 'qemu' && type !== 'lxc') || !isValidVMID(vmid)) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(proxmoxUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }
  if (!parsed.origin || parsed.origin === 'null') {
    return null;
  }

  return `${parsed.origin}/#v1:0:=${encodeURIComponent(`${type}/${vmid}`)}`;
}
