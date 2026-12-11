<script lang="ts">
  import { onMount } from 'svelte';

  type HealthState = 'checking' | 'healthy' | 'unreachable';

  interface HealthResponse {
    status?: string;
    version?: string;
  }

  let healthState = $state<HealthState>('checking');
  let version = $state<string | null>(null);

  async function checkHealth(): Promise<void> {
    healthState = 'checking';
    version = null;

    try {
      const response = await fetch('/healthz', {
        headers: { Accept: 'application/json' },
      });

      if (!response.ok) {
        healthState = 'unreachable';
        return;
      }

      const data: HealthResponse = await response.json();
      if (data.status && data.status !== 'ok') {
        healthState = 'unreachable';
        return;
      }

      version = typeof data.version === 'string' && data.version.trim() !== ''
        ? data.version.trim()
        : null;
      healthState = 'healthy';
    } catch {
      healthState = 'unreachable';
    }
  }

  onMount(() => {
    void checkHealth();
  });
</script>

<main class="page">
  <section class="card" aria-labelledby="labdeck-title">
    <header class="header">
      <div class="title-group">
        <h1 id="labdeck-title">LabDeck</h1>
        <p class="subtitle">Lightweight Proxmox VE Manager</p>
      </div>
      <span class="badge">Milestone M0</span>
    </header>

    <div
      class="status-panel"
      data-status={healthState}
      role="status"
      aria-live="polite"
    >
      <div class="status-row">
        {#if healthState === 'healthy'}
          <svg
            class="status-icon"
            viewBox="0 0 20 20"
            fill="currentColor"
            aria-hidden="true"
          >
            <path
              fill-rule="evenodd"
              d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm3.707-9.293a1 1 0 0 0-1.414-1.414L9 10.586 7.707 9.293a1 1 0 0 0-1.414 1.414l2 2a1 1 0 0 0 1.414 0l4-4Z"
              clip-rule="evenodd"
            />
          </svg>
          <span class="status-label">Backend healthy</span>
        {:else if healthState === 'checking'}
          <svg
            class="status-icon"
            viewBox="0 0 20 20"
            fill="currentColor"
            aria-hidden="true"
          >
            <path
              fill-rule="evenodd"
              d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm.75-11.25a.75.75 0 0 0-1.5 0v3.5c0 .199.079.39.22.53l2.25 2.25a.75.75 0 1 0 1.06-1.06l-2.03-2.03V6.75Z"
              clip-rule="evenodd"
            />
          </svg>
          <span class="status-label">Checking backend...</span>
        {:else}
          <svg
            class="status-icon"
            viewBox="0 0 20 20"
            fill="currentColor"
            aria-hidden="true"
          >
            <path
              fill-rule="evenodd"
              d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm-.75-11.25a.75.75 0 0 1 1.5 0v4a.75.75 0 0 1-1.5 0v-4Zm.75 7.5a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z"
              clip-rule="evenodd"
            />
          </svg>
          <span class="status-label">Backend unreachable</span>
        {/if}
      </div>

      {#if healthState === 'healthy' && version}
        <p class="status-meta">Version: {version}</p>
      {/if}

      {#if healthState === 'unreachable'}
        <button type="button" class="retry-btn" onclick={() => void checkHealth()}>
          Retry
        </button>
      {/if}
    </div>
  </section>
</main>
