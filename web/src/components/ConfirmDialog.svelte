<script lang="ts">
  import { trapFocusKeydown } from '../lib/focus.ts';

  interface Props {
    open: boolean;
    title: string;
    description: string;
    targets?: string[];
    confirmLabel: string;
    tone?: 'primary' | 'warn' | 'danger';
    onConfirm: () => void;
    onCancel: () => void;
  }

  let {
    open,
    title,
    description,
    targets = [],
    confirmLabel,
    tone = 'warn',
    onConfirm,
    onCancel,
  }: Props = $props();

  const titleId = 'confirm-dialog-title';
  const descId = 'confirm-dialog-desc';

  let dialogEl = $state<HTMLDivElement | null>(null);
  let cancelButton = $state<HTMLButtonElement | null>(null);
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;

  $effect(() => {
    if (open && !wasOpen) {
      wasOpen = true;
      previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      queueMicrotask(() => {
        cancelButton?.focus();
      });
    } else if (!open && wasOpen) {
      wasOpen = false;
      if (previousFocus && previousFocus.isConnected) {
        previousFocus.focus();
      }
      previousFocus = null;
    }
  });

  function handleWindowKeydown(event: KeyboardEvent): void {
    if (!open) {
      return;
    }
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      onCancel();
      return;
    }
    if (event.key === 'Tab') {
      trapFocusKeydown(event, dialogEl);
    }
  }

  function handleBackdropClick(event: MouseEvent): void {
    if (event.target === event.currentTarget) {
      onCancel();
    }
  }

  function confirmButtonClass(): string {
    switch (tone) {
      case 'danger':
        return 'btn-danger';
      case 'warn':
        return 'btn-warn';
      default:
        return 'btn-primary';
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if open}
  <div class="modal-backdrop" role="presentation" onclick={handleBackdropClick}>
    <div
      bind:this={dialogEl}
      class="modal-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby={titleId}
      aria-describedby={descId}
    >
      <div class="modal-header">
        <span class="modal-tone-icon" data-tone={tone} aria-hidden="true">
          {#if tone === 'danger'}
            <svg class="icon-md" viewBox="0 0 20 20" fill="currentColor">
              <path
                fill-rule="evenodd"
                d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16ZM8.28 7.22a.75.75 0 0 0-1.06 1.06L8.94 10l-1.72 1.72a.75.75 0 1 0 1.06 1.06L10 11.06l1.72 1.72a.75.75 0 1 0 1.06-1.06L11.06 10l1.72-1.72a.75.75 0 0 0-1.06-1.06L10 8.94 8.28 7.22Z"
                clip-rule="evenodd"
              />
            </svg>
          {:else}
            <svg class="icon-md" viewBox="0 0 20 20" fill="currentColor">
              <path
                fill-rule="evenodd"
                d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495ZM10 5a.75.75 0 0 1 .75.75v3.5a.75.75 0 0 1-1.5 0v-3.5A.75.75 0 0 1 10 5Zm0 9a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z"
                clip-rule="evenodd"
              />
            </svg>
          {/if}
        </span>
        <h2 id={titleId} class="modal-title">{title}</h2>
      </div>

      <p id={descId} class="modal-desc">{description}</p>

      {#if targets.length > 0}
        <ul class="modal-target-list" aria-label="Affected guests">
          {#each targets as target, idx (`${idx}-${target}`)}
            <li class="modal-target-item">{target}</li>
          {/each}
        </ul>
      {/if}

      <div class="modal-actions">
        <button
          bind:this={cancelButton}
          type="button"
          class="btn-secondary"
          onclick={onCancel}
        >
          Cancel
        </button>
        <button type="button" class={confirmButtonClass()} onclick={onConfirm}>
          {confirmLabel}
        </button>
      </div>
    </div>
  </div>
{/if}
