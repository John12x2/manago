<script lang="ts">
  import {
    filterCommands,
    type CommandAction,
    type CommandGroup,
    type CommandItem,
  } from '../lib/commands.ts';
  import { trapFocusKeydown } from '../lib/focus.ts';
  import type { GuestSummary, ThemeMode } from '../lib/types.ts';

  interface Props {
    open: boolean;
    guests: GuestSummary[];
    readOnly?: boolean;
    theme: ThemeMode;
    onClose: () => void;
    onExecute: (action: CommandAction) => void;
  }

  interface CommandSection {
    group: CommandGroup;
    entries: Array<{ item: CommandItem; index: number }>;
  }

  const LISTBOX_ID = 'm7-palette-listbox';

  let { open, guests, readOnly = false, theme, onClose, onExecute }: Props = $props();

  let query = $state('');
  let activeIndex = $state(0);
  let dialogEl = $state<HTMLDivElement | null>(null);
  let inputEl = $state<HTMLInputElement | null>(null);
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;

  let items = $derived(open ? filterCommands(query, guests, readOnly, theme) : []);

  let sections = $derived.by((): CommandSection[] => {
    const grouped: CommandSection[] = [];
    for (let index = 0; index < items.length; index += 1) {
      const item = items[index];
      const last = grouped[grouped.length - 1];
      if (last && last.group === item.group) {
        last.entries.push({ item, index });
      } else {
        grouped.push({ group: item.group, entries: [{ item, index }] });
      }
    }
    return grouped;
  });

  let activeOptionId = $derived(
    activeIndex >= 0 && activeIndex < items.length ? optionId(activeIndex) : undefined,
  );

  function optionId(index: number): string {
    return `m7-palette-option-${index}`;
  }

  $effect(() => {
    if (open && !wasOpen) {
      wasOpen = true;
      query = '';
      activeIndex = 0;
      previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      queueMicrotask(() => {
        inputEl?.focus();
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

  $effect(() => {
    if (items.length === 0) {
      activeIndex = -1;
    } else if (activeIndex < 0 || activeIndex >= items.length) {
      activeIndex = 0;
    }
  });

  function scrollOptionIntoView(index: number): void {
    if (index < 0 || typeof document === 'undefined') {
      return;
    }
    queueMicrotask(() => {
      document.getElementById(optionId(index))?.scrollIntoView({ block: 'nearest' });
    });
  }

  function moveHighlight(delta: number): void {
    if (items.length === 0) {
      activeIndex = -1;
      return;
    }
    const base = activeIndex < 0 ? 0 : activeIndex;
    const next = (base + delta + items.length) % items.length;
    activeIndex = next;
    scrollOptionIntoView(next);
  }

  function executeItem(item: CommandItem): void {
    if (item.disabled) {
      return;
    }
    onClose();
    onExecute(item.action);
  }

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

  function handleInputKeydown(event: KeyboardEvent): void {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      moveHighlight(1);
      return;
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault();
      moveHighlight(-1);
      return;
    }
    if (event.key === 'Enter') {
      event.preventDefault();
      const item = activeIndex >= 0 ? items[activeIndex] : undefined;
      if (item && !item.disabled) {
        executeItem(item);
      }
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
  <div class="modal-backdrop palette-backdrop" role="presentation" onclick={handleBackdropClick}>
    <div
      bind:this={dialogEl}
      class="palette-dialog"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div class="palette-search-row">
        <svg class="palette-search-icon" viewBox="0 0 20 20" fill="currentColor" aria-hidden="true">
          <path
            fill-rule="evenodd"
            d="M9 3.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11ZM2 9a7 7 0 1 1 12.452 4.391l3.328 3.329a.75.75 0 1 1-1.06 1.06l-3.329-3.328A7 7 0 0 1 2 9Z"
            clip-rule="evenodd"
          />
        </svg>
        <input
          bind:this={inputEl}
          type="search"
          class="palette-input"
          role="combobox"
          aria-expanded="true"
          aria-autocomplete="list"
          aria-controls={LISTBOX_ID}
          aria-activedescendant={activeOptionId}
          aria-label="Command palette search"
          autocomplete="off"
          spellcheck={false}
          placeholder="Type a command or search guests (e.g. restart pihole)..."
          value={query}
          oninput={(e) => {
            query = e.currentTarget.value;
            activeIndex = 0;
          }}
          onkeydown={handleInputKeydown}
        />
        <button type="button" class="btn-ghost palette-esc-btn" onclick={onClose} aria-label="Close command palette">
          Esc
        </button>
      </div>

      <div id={LISTBOX_ID} class="palette-listbox" role="listbox" aria-label="Commands">
        {#if items.length === 0}
          <div class="palette-empty">
            <p class="palette-empty-title">No matching commands or guests</p>
            <p class="palette-empty-hint">
              Try a guest name, VMID, node, or action like <code>restart pihole</code> or <code>backups 100</code>.
            </p>
          </div>
        {:else}
          {#each sections as section (section.group)}
            <div class="palette-group" role="group" aria-label={section.group}>
              <div class="palette-group-heading" aria-hidden="true">{section.group}</div>
              {#each section.entries as { item, index } (item.id)}
                <div
                  id={optionId(index)}
                  class="palette-option"
                  role="option"
                  tabindex="-1"
                  aria-selected={index === activeIndex}
                  aria-disabled={item.disabled ? 'true' : undefined}
                  data-active={index === activeIndex ? 'true' : undefined}
                  data-disabled={item.disabled ? 'true' : undefined}
                  onmouseenter={() => {
                    activeIndex = index;
                  }}
                  onclick={() => executeItem(item)}
                  onkeydown={handleInputKeydown}
                >
                  <div class="palette-option-main">
                    <span class="palette-option-label">{item.label}</span>
                    {#if item.subtitle}
                      <span class="palette-option-subtitle">{item.subtitle}</span>
                    {/if}
                  </div>
                  <div class="palette-option-meta">
                    {#if item.disabledReason}
                      <span class="palette-option-disabled-reason">{item.disabledReason}</span>
                    {/if}
                    {#if item.badge}
                      <span class="palette-option-badge" data-badge={item.badge}>{item.badge}</span>
                    {/if}
                    {#if item.shortcutHint}
                      <kbd class="palette-option-kbd">{item.shortcutHint}</kbd>
                    {/if}
                  </div>
                </div>
              {/each}
            </div>
          {/each}
        {/if}
      </div>

      <div class="palette-footer" aria-hidden="true">
        <span><kbd>↑</kbd><kbd>↓</kbd> Navigate</span>
        <span><kbd>Enter</kbd> Run</span>
        <span><kbd>Esc</kbd> Close</span>
      </div>
    </div>
  </div>
{/if}
