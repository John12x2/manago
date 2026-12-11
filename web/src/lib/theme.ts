import type { ThemeMode } from './types.ts';

export const STORAGE_KEY = 'labdeck_theme';

/** Reads the persisted theme preference, falling back to 'system'. */
export function getStoredTheme(): ThemeMode {
  try {
    if (typeof localStorage === 'undefined') {
      return 'system';
    }
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === 'system' || stored === 'light' || stored === 'dark') {
      return stored;
    }
    return 'system';
  } catch {
    return 'system';
  }
}

/** Applies the theme mode to the document root and persists it to localStorage. */
export function applyTheme(mode: ThemeMode): void {
  if (typeof document !== 'undefined') {
    if (mode === 'light' || mode === 'dark') {
      document.documentElement.setAttribute('data-theme', mode);
    } else {
      document.documentElement.removeAttribute('data-theme');
    }
  }

  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(STORAGE_KEY, mode);
    }
  } catch {
    // Ignore storage errors (e.g., private browsing or disabled storage).
  }
}
