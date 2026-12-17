<script lang="ts">
  import { trapFocusKeydown } from '../lib/focus.ts';

  interface Props {
    open: boolean;
    onClose: () => void;
  }

  interface ShortcutRow {
    keys: string[];
    separator?: 'or' | 'then';
    description: string;
  }

  const TITLE_ID = 'shortcuts-help-title';

  const SHORTCUTS: readonly ShortcutRow[] = [
    { keys: ['Ctrl + K', 'Cmd + K'], separator: 'or', description: 'Open Command Palette' },
    { keys: ['/'], description: 'Focus guest search on Dashboard' },
    { keys: ['g', 'd'], separator: 'then', description: 'Go to Dashboard' },
    { keys: ['g', 's'], separator: 'then', description: 'Go to Settings' },
    { keys: ['g', 't'], separator: 'then', description: 'Open Recent Tasks drawer' },
    { keys: ['?'], description: 'Show Keyboard Shortcuts' },
    { keys: ['Esc'], description: 'Close open dialog, palette, or drawer' },
  ];

  let { open, onClose }: Props = $props();

  let dialogEl = $state<HTMLDivElement | null>(null);
  let closeButton = $state<HTMLButtonElement | null>(null);
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;

  $effect(() => {
    if (open && !wasOpen) {
      wasOpen = true;
      previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      queueMicrotask(() => {
        closeButton?.focus();
      });
    } else if (!open && wasOpen) {
      wasOpen = false;
      const target = previousFocus;
      previousFocus = null;
      if (target && target.isConnected) {
        target.focus();
      }
    }
  });

  function handleWindowKeydown(event: KeyboardEvent): void {
    if (!open) {
      return;
    }
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      onClose();
      return;
    }
    if (event.key === 'Tab') {
      trapFocusKeydown(event, dialogEl);
    }
  }

  function handleBackdropClick(event: MouseEvent): void {
    if (event.target === event.currentTarget) {
      onClose();
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if open}
  <div class="modal-backdrop shortcuts-backdrop" role="presentation" onclick={handleBackdropClick}>
    <div
      bind:this={dialogEl}
      class="modal-dialog shortcuts-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby={TITLE_ID}
    >
      <div class="shortcuts-header">
        <div>
          <h2 id={TITLE_ID} class="modal-title">Keyboard Shortcuts</h2>
          <p class="shortcuts-subtitle">Global shortcuts work anywhere outside text inputs.</p>
        </div>
        <button
          bind:this={closeButton}
          type="button"
          class="btn-ghost shortcuts-close-btn"
          aria-label="Close keyboard shortcuts"
          onclick={onClose}
        >
          Close
        </button>
      </div>

      <dl class="shortcuts-list">
        {#each SHORTCUTS as row (row.description)}
          <div class="shortcuts-row">
            <dt class="shortcuts-desc">{row.description}</dt>
            <dd class="shortcuts-keys">
              {#each row.keys as key, idx (key)}
                {#if idx > 0}
                  <span class="shortcuts-sep">{row.separator === 'then' ? 'then' : '/'}</span>
                {/if}
                <kbd class="shortcuts-kbd">{key}</kbd>
              {/each}
            </dd>
          </div>
        {/each}
      </dl>

      <div class="modal-actions">
        <button type="button" class="btn-secondary" onclick={onClose}>Done</button>
      </div>
    </div>
  </div>
{/if}
