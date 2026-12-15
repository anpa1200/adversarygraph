export const appearances = [
  { id: 'dark', label: 'Dark', description: 'Original navy interface' },
  { id: 'light', label: 'Light', description: 'Original layout, light surfaces' },
  { id: 'new-dark', label: 'New Dark', description: '1200km.com charcoal and silver' },
  { id: 'new-light', label: 'New Light', description: '1200km.com off-white and burgundy' },
] as const;
export type Appearance = typeof appearances[number]['id'];

const storageKey = 'adversarygraph.appearance.v1';

export function readAppearance(): Appearance {
  try {
    const saved = window.localStorage.getItem(storageKey);
    return appearances.find(option => option.id === saved)?.id ?? 'dark';
  } catch {
    return 'dark';
  }
}

export function applyAppearance(value: Appearance, save = false) {
  document.documentElement.dataset.appearance = value;
  if (save) {
    try {
      window.localStorage.setItem(storageKey, value);
    } catch {
      // The current selection still works with browser storage disabled.
    }
  }
}
