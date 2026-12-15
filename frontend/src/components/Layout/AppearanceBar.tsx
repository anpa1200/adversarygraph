import { useEffect, useId, useRef, useState } from 'react';
import { appearances, applyAppearance, readAppearance } from '@/config/appearance';
import type { Appearance } from '@/config/appearance';

export function AppearanceBar({ navigationOpen, onToggleNavigation }: {
  navigationOpen: boolean;
  onToggleNavigation: () => void;
}) {
  const [selected, setSelected] = useState(readAppearance);
  const menu = useRef<HTMLDetailsElement>(null);
  const trigger = useRef<HTMLElement | null>(null);
  const id = useId();
  const current = appearances.find(option => option.id === selected)!;

  useEffect(() => {
    const dismiss = (event: PointerEvent) => {
      if (event.target instanceof Node && !menu.current?.contains(event.target) && menu.current) {
        menu.current.open = false;
      }
    };
    document.addEventListener('pointerdown', dismiss);
    return () => document.removeEventListener('pointerdown', dismiss);
  }, []);

  function choose(value: Appearance) {
    applyAppearance(value, true);
    setSelected(value);
    if (menu.current) menu.current.open = false;
    trigger.current?.focus();
  }

  return (
    <div className="appearance-bar">
      <div className="appearance-context">
        <button type="button" className="mobile-nav-toggle" aria-controls="app-sidebar"
          aria-expanded={navigationOpen} onClick={onToggleNavigation}>Navigation</button>
        <span className="site-workbench-brand">AdversaryGraph <span>Security research</span></span>
        <span className="appearance-context-label">Intelligence workbench</span>
      </div>
      <details ref={menu} className="appearance-menu" onKeyDown={event => {
        if (event.key === 'Escape' && menu.current?.open) {
          menu.current.open = false;
          trigger.current?.focus();
          event.stopPropagation();
        }
      }}>
        <summary ref={node => { trigger.current = node; }} aria-controls={id}>
          <span className="appearance-swatch" data-swatch={selected} aria-hidden="true" />
          Appearance <span className="appearance-current">{current.label}</span>
          <span className="appearance-caret" aria-hidden="true">⌄</span>
        </summary>
        <div id={id} role="group" aria-label="Appearance options" className="appearance-options">
          {appearances.map(option => (
            <button key={option.id} type="button" aria-pressed={selected === option.id}
              aria-label={option.label} title={option.description} onClick={() => choose(option.id)}>
              <span className="appearance-swatch" data-swatch={option.id} aria-hidden="true" />
              {option.label}
            </button>
          ))}
        </div>
      </details>
    </div>
  );
}
