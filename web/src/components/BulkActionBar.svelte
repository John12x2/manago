<script lang="ts">
  import type { PowerAction } from '../lib/types.ts';

  interface Props {
    selectedCount: number;
    readOnly: boolean;
    onAction: (action: PowerAction) => void;
    onClear: () => void;
  }

  let { selectedCount, readOnly, onAction, onClear }: Props = $props();
</script>

{#if selectedCount > 0 && !readOnly}
  <section class="bulk-bar" aria-label="Bulk actions">
    <div class="bulk-bar-info">
      <span class="bulk-count-badge">{selectedCount} selected</span>
    </div>

    <div class="bulk-bar-actions">
      <button
        type="button"
        class="btn-primary bulk-btn"
        disabled={readOnly}
        onclick={() => onAction('start')}
      >
        <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
          <path
            d="M6.3 2.84A1.5 1.5 0 0 0 4 4.11v11.78a1.5 1.5 0 0 0 2.3 1.27l9.344-5.891a1.5 1.5 0 0 0 0-2.538L6.3 2.841Z"
          />
        </svg>
        <span>Start</span>
      </button>

      <button
        type="button"
        class="btn-secondary bulk-btn"
        disabled={readOnly}
        onclick={() => onAction('shutdown')}
      >
        <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
          <path
            fill-rule="evenodd"
            d="M10 2a.75.75 0 0 1 .75.75v6.5a.75.75 0 0 1-1.5 0v-6.5A.75.75 0 0 1 10 2ZM5.636 4.636a.75.75 0 0 1 0 1.06 6 6 0 1 0 8.728 0 .75.75 0 1 1 1.06-1.06 7.5 7.5 0 1 1-10.848 0 .75.75 0 0 1 1.06 0Z"
            clip-rule="evenodd"
          />
        </svg>
        <span>Shutdown</span>
      </button>

      <button
        type="button"
        class="btn-secondary bulk-btn"
        disabled={readOnly}
        onclick={() => onAction('reboot')}
      >
        <svg class="icon-sm" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
          <path
            fill-rule="evenodd"
            d="M15.312 11.424a5.5 5.5 0 0 1-9.201 2.466l-.312-.311h2.433a.75.75 0 0 0 0-1.5H3.989a.75.75 0 0 0-.75.75v4.242a.75.75 0 0 0 1.5 0v-2.43l.31.31a7 7 0 0 0 11.712-3.138.75.75 0 0 0-1.449-.39Zm1.23-3.723a.75.75 0 0 0 .219-.53V2.929a.75.75 0 0 0-1.5 0V5.36l-.31-.31A7 7 0 0 0 3.239 8.188a.75.75 0 1 0 1.448.389A5.5 5.5 0 0 1 13.89 6.11l.311.31h-2.432a.75.75 0 0 0 0 1.5h4.243a.75.75 0 0 0 .53-.219Z"
            clip-rule="evenodd"
          />
        </svg>
        <span>Reboot</span>
      </button>

      <button type="button" class="btn-ghost bulk-btn" onclick={onClear}>
        Clear
      </button>
    </div>
  </section>
{/if}
