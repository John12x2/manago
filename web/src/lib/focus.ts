const EDITABLE_CLOSEST_SELECTOR =
  '[contenteditable=""], [contenteditable="true"], [role="textbox"], [role="combobox"]';

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  '[href]',
  'input:not([disabled])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"]):not([disabled])',
].join(', ');

/**
 * Returns true if the event target is an editable form control or contenteditable/textbox region.
 * Safe to call in SSR/Node environments where DOM globals may be absent.
 */
export function isEditableTarget(target: EventTarget | null): boolean {
  if (typeof HTMLElement === 'undefined' || !(target instanceof HTMLElement)) {
    return false;
  }

  const tag = target.tagName.toLowerCase();
  if (tag === 'input' || tag === 'textarea' || tag === 'select') {
    return true;
  }

  if (target.isContentEditable) {
    return true;
  }

  return target.closest(EDITABLE_CLOSEST_SELECTOR) !== null;
}

/**
 * Traps Tab/Shift+Tab keyboard focus within a visible modal container.
 */
export function trapFocusKeydown(event: KeyboardEvent, container: HTMLElement | null): void {
  if (event.key !== 'Tab' || !container) {
    return;
  }

  const focusables = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    (el) => el.getClientRects().length > 0,
  );

  if (focusables.length === 0) {
    event.preventDefault();
    return;
  }

  const first = focusables[0];
  const last = focusables[focusables.length - 1];
  const active =
    typeof document !== 'undefined' && document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;
  const isInside = active !== null && container.contains(active);

  if (event.shiftKey) {
    if (!isInside || active === first || !focusables.includes(active)) {
      event.preventDefault();
      last.focus();
    }
    return;
  }

  if (!isInside || active === last || !focusables.includes(active)) {
    event.preventDefault();
    first.focus();
  }
}
