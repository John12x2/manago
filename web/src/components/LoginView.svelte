<script lang="ts">
  import { ApiError, login } from '../lib/api.ts';
  import type { AuthSession } from '../lib/types.ts';

  interface Props {
    notice?: string | null;
    onSuccess: (session: AuthSession) => void;
  }

  let { notice = null, onSuccess }: Props = $props();

  let username = $state('');
  let password = $state('');
  let showPassword = $state(false);
  let submitting = $state(false);
  let errorMessage = $state<string | null>(null);
  let cooldownSeconds = $state(0);

  $effect(() => {
    if (cooldownSeconds <= 0) {
      return;
    }
    const timer = window.setInterval(() => {
      cooldownSeconds = Math.max(0, cooldownSeconds - 1);
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  });

  async function handleSubmit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (submitting || cooldownSeconds > 0) {
      return;
    }

    const trimmedUser = username.trim();
    if (!trimmedUser || password.length === 0) {
      errorMessage = 'Enter both username and password.';
      password = '';
      return;
    }

    submitting = true;
    errorMessage = null;

    try {
      const session = await login(trimmedUser, password);
      password = '';
      onSuccess(session);
    } catch (err) {
      password = '';
      if (err instanceof ApiError) {
        errorMessage = err.message;
        if (err.status === 429 && err.retryAfter !== undefined && err.retryAfter > 0) {
          cooldownSeconds = err.retryAfter;
        }
      } else {
        errorMessage = err instanceof Error ? err.message : 'Sign-in failed. Please try again.';
      }
    } finally {
      submitting = false;
    }
  }
</script>

<div class="m6-login-shell">
  <main class="m6-login-card" aria-labelledby="login-title">
    <div class="m6-login-header">
      <div class="m6-login-brand">
        <svg class="brand-emblem m6-login-emblem" width="24" height="24" viewBox="0 0 20 20" fill="none" aria-hidden="true">
          <rect x="2.5" y="3" width="15" height="3.75" rx="1.25" fill="currentColor" />
          <rect x="2.5" y="8.125" width="15" height="3.75" rx="1.25" fill="currentColor" fill-opacity="0.72" />
          <rect x="2.5" y="13.25" width="15" height="3.75" rx="1.25" fill="currentColor" fill-opacity="0.42" />
        </svg>
        <h1 id="login-title" class="m6-login-title">LabDeck</h1>
      </div>
      <p class="m6-login-subtitle">Sign in to manage your Proxmox VE lab</p>
    </div>

    {#if errorMessage}
      <div class="m6-alert" data-tone="err" role="alert">
        <svg class="icon-md m6-alert-icon" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
          <path
            fill-rule="evenodd"
            d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM8.28 7.22a.75.75 0 0 0-1.06 1.06L8.94 10l-1.72 1.72a.75.75 0 1 0 1.06 1.06L10 11.06l1.72 1.72a.75.75 0 1 0 1.06-1.06L11.06 10l1.72-1.72a.75.75 0 0 0-1.06-1.06L10 8.94 8.28 7.22Z"
            clip-rule="evenodd"
          />
        </svg>
        <div class="m6-alert-body">
          <p class="m6-alert-text">{errorMessage}</p>
          {#if cooldownSeconds > 0}
            <p class="m6-alert-meta">Too many attempts. Try again in {cooldownSeconds}s.</p>
          {/if}
        </div>
      </div>
    {:else if notice}
      <div class="m6-alert" data-tone="warn" role="alert">
        <svg class="icon-md m6-alert-icon" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
          <path
            fill-rule="evenodd"
            d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495ZM10 5a.75.75 0 0 1 .75.75v3.5a.75.75 0 0 1-1.5 0v-3.5A.75.75 0 0 1 10 5Zm0 9a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z"
            clip-rule="evenodd"
          />
        </svg>
        <div class="m6-alert-body">
          <p class="m6-alert-text">{notice}</p>
        </div>
      </div>
    {/if}

    <form class="m6-login-form" onsubmit={handleSubmit}>
      <div class="m5-field">
        <label class="m5-label" for="login-username">Username</label>
        <input
          id="login-username"
          class="control-input m5-input"
          type="text"
          name="username"
          autocomplete="username"
          autocapitalize="none"
          spellcheck="false"
          required
          disabled={submitting}
          bind:value={username}
        />
      </div>

      <div class="m5-field">
        <label class="m5-label" for="login-password">Password</label>
        <div class="m6-password-wrap">
          <input
            id="login-password"
            class="control-input m5-input m6-password-input"
            type={showPassword ? 'text' : 'password'}
            name="password"
            autocomplete="current-password"
            required
            disabled={submitting}
            bind:value={password}
          />
          <button
            type="button"
            class="m6-password-toggle"
            aria-label={showPassword ? 'Hide password' : 'Show password'}
            aria-pressed={showPassword}
            disabled={submitting}
            onclick={() => {
              showPassword = !showPassword;
            }}
          >
            {#if showPassword}
              <svg class="icon-md" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                <path
                  fill-rule="evenodd"
                  d="M3.28 2.22a.75.75 0 0 0-1.06 1.06l14.5 14.5a.75.75 0 1 0 1.06-1.06l-1.745-1.745a10.029 10.029 0 0 0 3.3-4.38 1.651 1.651 0 0 0 0-1.185A10.004 10.004 0 0 0 9.999 3a9.956 9.956 0 0 0-4.744 1.194L3.28 2.22ZM7.752 6.69l1.092 1.092a2.5 2.5 0 0 1 3.374 3.373l1.091 1.092a4 4 0 0 0-5.557-5.557Z"
                  clip-rule="evenodd"
                />
                <path
                  d="m10.748 13.93 2.523 2.523a9.987 9.987 0 0 1-3.27.547c-4.258 0-7.894-2.66-9.337-6.41a1.651 1.651 0 0 1 0-1.186A10.007 10.007 0 0 1 2.839 6.02L6.07 9.252a4 4 0 0 0 4.678 4.678Z"
                />
              </svg>
            {:else}
              <svg class="icon-md" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
                <path d="M10 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5Z" />
                <path
                  fill-rule="evenodd"
                  d="M.664 10.59a1.651 1.651 0 0 1 0-1.186A10.004 10.004 0 0 1 10 3c4.257 0 7.893 2.66 9.336 6.41.147.381.146.804 0 1.186A10.004 10.004 0 0 1 10 17c-4.257 0-7.893-2.66-9.336-6.41ZM14 10a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z"
                  clip-rule="evenodd"
                />
              </svg>
            {/if}
          </button>
        </div>
      </div>

      <button
        type="submit"
        class="btn-primary m6-login-submit"
        disabled={submitting || cooldownSeconds > 0}
        aria-busy={submitting}
      >
        {#if submitting}
          <span class="m6-spinner" aria-hidden="true"></span>
          <span>Signing in…</span>
        {:else if cooldownSeconds > 0}
          <span>Sign in ({cooldownSeconds}s)</span>
        {:else}
          <span>Sign in</span>
        {/if}
      </button>
    </form>
  </main>
</div>
