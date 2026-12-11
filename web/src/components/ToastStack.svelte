<script lang="ts">
  import type { ToastItem } from '../lib/types.ts';

  interface Props {
    toasts: ToastItem[];
    onDismiss: (id: string) => void;
    onViewTask: (node: string, upid: string) => void;
  }

  let { toasts, onDismiss, onViewTask }: Props = $props();
</script>

<div class="toast-stack" aria-live="polite" aria-atomic="false">
  {#each toasts as toast (toast.id)}
    <div class="toast" data-tone={toast.tone}>
      <span class="toast-icon" aria-hidden="true">
        {#if toast.tone === 'ok'}
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor">
            <path
              fill-rule="evenodd"
              d="M10 18a8 8 0 1 0 0-16 8 8 0 0 0 0 16Zm3.857-9.809a.75.75 0 0 0-1.214-.882l-3.483 4.79-1.88-1.88a.75.75 0 1 0-1.06 1.061l2.5 2.5a.75.75 0 0 0 1.137-.089l4-5.5Z"
              clip-rule="evenodd"
            />
          </svg>
        {:else if toast.tone === 'err'}
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor">
            <path
              fill-rule="evenodd"
              d="M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Zm-8-5a.75.75 0 0 1 .75.75v4.5a.75.75 0 0 1-1.5 0v-4.5A.75.75 0 0 1 10 5Zm0 10a1 1 0 1 0 0-2 1 1 0 0 0 0 2Z"
              clip-rule="evenodd"
            />
          </svg>
        {:else}
          <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor">
            <path
              fill-rule="evenodd"
              d="M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Zm-7-4a1 1 0 1 1-2 0 1 1 0 0 1 2 0ZM9 9a.75.75 0 0 0 0 1.5h.253a.25.25 0 0 1 .244.304l-.459 2.066A1.75 1.75 0 0 0 10.747 15H11a.75.75 0 0 0 0-1.5h-.253a.25.25 0 0 1-.244-.304l.459-2.066A1.75 1.75 0 0 0 9.253 9H9Z"
              clip-rule="evenodd"
            />
          </svg>
        {/if}
      </span>

      <div class="toast-content">
        <p class="toast-message">{toast.message}</p>
        {#if toast.taskNode && toast.taskUpid}
          <button
            type="button"
            class="toast-link-btn"
            onclick={() => onViewTask(toast.taskNode!, toast.taskUpid!)}
          >
            View log
          </button>
        {/if}
      </div>

      <button
        type="button"
        class="toast-dismiss-btn"
        aria-label="Dismiss notification"
        onclick={() => onDismiss(toast.id)}
      >
        <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
          <path
            d="M6.28 5.22a.75.75 0 0 0-1.06 1.06L8.94 10l-3.72 3.72a.75.75 0 1 0 1.06 1.06L10 11.06l3.72 3.72a.75.75 0 1 0 1.06-1.06L11.06 10l3.72-3.72a.75.75 0 0 0-1.06-1.06L10 8.94 6.28 5.22Z"
          />
        </svg>
      </button>
    </div>
  {/each}
</div>
