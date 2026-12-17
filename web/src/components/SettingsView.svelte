<script lang="ts">
  import { onMount } from 'svelte';
  import { fetchSettings, testProxmoxConnection } from '../lib/api.ts';
  import type {
    AuthSession,
    ConnectionTestErrorCode,
    ConnectionTestResult,
    SettingsInfo,
    TLSMode,
    ThemeMode,
  } from '../lib/types.ts';

  interface Props {
    session: AuthSession;
    theme: ThemeMode;
    signingOut?: boolean;
    onThemeChange: (mode: ThemeMode) => void;
    onBack: () => void;
    onSignOut: () => void;
  }

  const THEME_OPTIONS: ReadonlyArray<{ value: ThemeMode; label: string }> = [
    { value: 'system', label: 'System' },
    { value: 'light', label: 'Light' },
    { value: 'dark', label: 'Dark' },
  ];

  let {
    session,
    theme,
    signingOut = false,
    onThemeChange,
    onBack,
    onSignOut,
  }: Props = $props();

  let settings = $state<SettingsInfo | null>(null);
  let loading = $state(true);
  let loadError = $state<string | null>(null);

  let testingConnection = $state(false);
  let testResult = $state<ConnectionTestResult | null>(null);
  let testRequestError = $state<string | null>(null);

  let loadController: AbortController | null = null;

  function tlsModeLabel(mode: TLSMode): string {
    switch (mode) {
      case 'fingerprint':
        return 'Certificate fingerprint pinning';
      case 'ca_bundle':
        return 'Custom CA bundle';
      case 'system_ca':
        return 'System CA trust store';
      case 'insecure_skip_verify':
        return 'Insecure (TLS verification disabled)';
    }
  }

  function errorBadgeLabel(code?: ConnectionTestErrorCode): string {
    switch (code) {
      case 'unconfigured':
        return 'Not Configured';
      case 'unreachable':
        return 'Unreachable';
      case 'tls_error':
        return 'TLS Failure';
      case 'bad_token':
        return 'Bad Token';
      case 'insufficient_permission':
        return 'Insufficient Permission';
      case 'upstream_error':
      default:
        return 'Upstream Error';
    }
  }

  function formatProxmoxVersion(res: ConnectionTestResult): string {
    const ver = res.proxmox_version?.trim() ?? '';
    const rel = res.proxmox_release?.trim() ?? '';
    if (ver && rel) {
      return `${ver} (release ${rel})`;
    }
    return ver || rel || 'Unknown';
  }

  async function loadSettings(): Promise<void> {
    loadController?.abort();
    const controller = new AbortController();
    loadController = controller;

    loading = true;
    loadError = null;

    try {
      const data = await fetchSettings(controller.signal);
      if (controller.signal.aborted) {
        return;
      }
      settings = data;
    } catch (err) {
      if (controller.signal.aborted) {
        return;
      }
      loadError = err instanceof Error ? err.message : 'Failed to load settings.';
    } finally {
      if (!controller.signal.aborted) {
        loading = false;
      }
    }
  }

  async function handleTestConnection(): Promise<void> {
    if (testingConnection) {
      return;
    }
    testingConnection = true;
    testResult = null;
    testRequestError = null;

    try {
      testResult = await testProxmoxConnection();
    } catch (err) {
      testRequestError =
        err instanceof Error ? err.message : 'Connection test failed unexpectedly.';
    } finally {
      testingConnection = false;
    }
  }

  onMount(() => {
    void loadSettings();
    return () => {
      loadController?.abort();
    };
  });
</script>

<section class="m6-settings-page" aria-labelledby="settings-page-title">
  <header class="m6-settings-header">
    <button type="button" class="btn-ghost detail-back-btn" onclick={onBack}>
      <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
        <path
          fill-rule="evenodd"
          d="M17 10a.75.75 0 0 1-.75.75H5.612l4.158 3.96a.75.75 0 1 1-1.04 1.08l-5.5-5.25a.75.75 0 0 1 0-1.08l5.5-5.25a.75.75 0 1 1 1.04 1.08L5.612 9.25H16.25A.75.75 0 0 1 17 10Z"
          clip-rule="evenodd"
        />
      </svg>
      <span>Back to Dashboard</span>
    </button>
    <div class="m6-settings-title-row">
      <h2 id="settings-page-title" class="detail-title">Settings</h2>
    </div>
  </header>

  {#if loading && !settings}
    <div class="m6-settings-grid" aria-busy="true" aria-label="Loading settings">
      <div class="detail-card skeleton-block">
        <div class="skeleton skeleton-title"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line"></div>
      </div>
      <div class="detail-card skeleton-block">
        <div class="skeleton skeleton-title"></div>
        <div class="skeleton skeleton-line"></div>
        <div class="skeleton skeleton-line"></div>
      </div>
    </div>
  {:else if loadError && !settings}
    <div class="detail-error-card" role="alert">
      <div>
        <h3>Unable to load settings</h3>
        <p>{loadError}</p>
      </div>
      <button type="button" class="btn-secondary" onclick={() => void loadSettings()}>
        Retry
      </button>
    </div>
  {/if}

  <div class="m6-settings-grid">
    {#if settings}
      <article class="detail-card m6-settings-card m6-settings-card-wide">
        <div class="detail-card-head m6-card-head-wrap">
          <div>
            <h3 class="detail-card-title">Proxmox Connection</h3>
            <p class="detail-muted-copy">Upstream cluster endpoint, authentication, and polling configuration.</p>
          </div>
          <button
            type="button"
            class="btn-primary"
            disabled={testingConnection}
            aria-busy={testingConnection}
            onclick={() => void handleTestConnection()}
          >
            {#if testingConnection}
              <span class="m6-spinner" aria-hidden="true"></span>
              <span>Testing…</span>
            {:else}
              <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                <path
                  fill-rule="evenodd"
                  d="M15.312 11.424a5.5 5.5 0 0 1-9.201 2.466l-.312-.311h2.433a.75.75 0 0 0 0-1.5H3.989a.75.75 0 0 0-.75.75v4.242a.75.75 0 0 0 1.5 0v-2.43l.31.31a7 7 0 0 0 11.712-3.138.75.75 0 0 0-1.449-.39Zm1.23-3.723a.75.75 0 0 0 .219-.53V2.929a.75.75 0 0 0-1.5 0V5.36l-.31-.31A7 7 0 0 0 3.239 8.188a.75.75 0 1 0 1.448.389A5.5 5.5 0 0 1 13.89 6.11l.311.31h-2.432a.75.75 0 0 0 0 1.5h4.243a.75.75 0 0 0 .53-.219Z"
                  clip-rule="evenodd"
                />
              </svg>
              <span>Test connection</span>
            {/if}
          </button>
        </div>

        {#if settings.tls_insecure_skip_verify}
          <div class="m5-warning-banner" role="alert">
            <svg class="icon-md m6-alert-icon" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
              <path
                fill-rule="evenodd"
                d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495ZM10 5a.75.75 0 0 1 .75.75v3.5a.75.75 0 0 1-1.5 0v-3.5A.75.75 0 0 1 10 5Zm0 9a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z"
                clip-rule="evenodd"
              />
            </svg>
            <div class="m5-warning-content">
              <p class="m5-warning-title">TLS certificate verification is disabled</p>
              <p class="m6-warning-copy">
                <code>insecure_skip_verify</code> is enabled. LabDeck will not verify the Proxmox VE server certificate. Configure a certificate fingerprint or custom CA bundle in <code>config.yaml</code> for production or untrusted networks.
              </p>
            </div>
          </div>
        {/if}

        <dl class="spec-dl">
          <div class="spec-dl-row">
            <dt>Proxmox URL</dt>
            <dd class="mono-val">{settings.proxmox_url || 'Not configured'}</dd>
          </div>
          <div class="spec-dl-row">
            <dt>Token ID</dt>
            <dd class="mono-val">{settings.token_id || 'Not configured'}</dd>
          </div>
          <div class="spec-dl-row">
            <dt>Token status</dt>
            <dd>
              <span class="status-badge" data-tone={settings.token_configured ? 'ok' : 'warn'}>
                {settings.token_configured ? 'Configured' : 'Not configured'}
              </span>
            </dd>
          </div>
          <div class="spec-dl-row">
            <dt>Mode</dt>
            <dd>
              <span class="status-badge" data-tone={settings.read_only ? 'warn' : 'ok'}>
                {settings.read_only ? 'Read-only' : 'Read-write'}
              </span>
            </dd>
          </div>
          <div class="spec-dl-row">
            <dt>Poll interval</dt>
            <dd class="mono-val">{settings.poll_interval_seconds}s</dd>
          </div>
          <div class="spec-dl-row">
            <dt>TLS verification</dt>
            <dd>
              <span class="status-badge" data-tone={settings.tls_insecure_skip_verify ? 'warn' : 'ok'}>
                {tlsModeLabel(settings.tls_mode)}
              </span>
            </dd>
          </div>
        </dl>

        {#if testingConnection}
          <div class="m6-diag-panel" data-state="pending" role="status" aria-live="polite">
            <div class="m6-diag-head">
              <span class="m6-spinner m6-spinner-ink" aria-hidden="true"></span>
              <span class="m6-diag-title">Running live Proxmox VE connection check…</span>
            </div>
          </div>
        {:else if testRequestError}
          <div class="m6-diag-panel" data-state="err" role="alert">
            <div class="m6-diag-head">
              <span class="status-badge" data-tone="err">Request Failed</span>
            </div>
            <p class="m6-diag-msg">{testRequestError}</p>
          </div>
        {:else if testResult}
          {#if testResult.ok}
            <div class="m6-diag-panel" data-state="ok" role="status" aria-live="polite">
              <div class="m6-diag-head">
                <span class="status-badge" data-tone="ok">Connected</span>
                <span class="mono-val m6-diag-latency">{testResult.latency_ms} ms</span>
              </div>
              <dl class="m6-diag-metrics">
                <div class="m6-diag-metric">
                  <dt>Proxmox VE</dt>
                  <dd class="mono-val">{formatProxmoxVersion(testResult)}</dd>
                </div>
                <div class="m6-diag-metric">
                  <dt>Nodes</dt>
                  <dd class="mono-val">{testResult.node_count !== undefined ? testResult.node_count : '—'}</dd>
                </div>
                <div class="m6-diag-metric">
                  <dt>Guests</dt>
                  <dd class="mono-val">{testResult.guest_count !== undefined ? testResult.guest_count : '—'}</dd>
                </div>
              </dl>
            </div>
          {:else}
            <div class="m6-diag-panel" data-state="err" role="alert">
              <div class="m6-diag-head">
                <span class="status-badge" data-tone="err">
                  {errorBadgeLabel(testResult.error_code)}
                </span>
                <span class="mono-val m6-diag-latency">{testResult.latency_ms} ms</span>
              </div>
              {#if testResult.message}
                <p class="m6-diag-msg">{testResult.message}</p>
              {/if}
              {#if testResult.hint}
                <p class="m6-diag-hint"><strong>Hint:</strong> {testResult.hint}</p>
              {/if}
            </div>
          {/if}
        {/if}
      </article>
    {/if}

    <article class="detail-card m6-settings-card">
      <div class="detail-card-head">
        <h3 class="detail-card-title">Appearance</h3>
      </div>
      <div class="m6-appearance-row">
        <span class="m5-label">Theme</span>
        <div class="segmented" role="group" aria-label="Appearance theme">
          {#each THEME_OPTIONS as opt (opt.value)}
            <button
              type="button"
              class="seg-btn"
              aria-pressed={theme === opt.value}
              onclick={() => onThemeChange(opt.value)}
            >
              {opt.label}
            </button>
          {/each}
        </div>
      </div>
      <p class="m5-muted-notice">
        Proxmox URL, API token, and admin credentials are managed in <code>config.yaml</code> (mode <code>0600</code>) or environment variables.
      </p>
    </article>

    <article class="detail-card m6-settings-card">
      <div class="detail-card-head">
        <h3 class="detail-card-title">Account &amp; Session</h3>
      </div>
      <dl class="spec-dl">
        <div class="spec-dl-row">
          <dt>Signed in as</dt>
          <dd class="mono-val">{settings?.auth_username || session.username}</dd>
        </div>
        {#if settings}
          <div class="spec-dl-row">
            <dt>LabDeck version</dt>
            <dd class="mono-val">{settings.version || 'dev'}</dd>
          </div>
          <div class="spec-dl-row">
            <dt>Session idle timeout</dt>
            <dd class="mono-val">{settings.session_idle_timeout}</dd>
          </div>
          <div class="spec-dl-row">
            <dt>Session max lifetime</dt>
            <dd class="mono-val">{settings.session_max_lifetime}</dd>
          </div>
        {/if}
      </dl>
      <div class="m6-account-actions">
        <button
          type="button"
          class="btn-secondary"
          disabled={signingOut}
          aria-busy={signingOut}
          onclick={onSignOut}
        >
          {#if signingOut}
            <span class="m6-spinner m6-spinner-ink" aria-hidden="true"></span>
            <span>Signing out…</span>
          {:else}
            <span>Sign out</span>
          {/if}
        </button>
      </div>
    </article>
  </div>
</section>
