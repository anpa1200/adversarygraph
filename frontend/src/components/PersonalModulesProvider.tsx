import { useEffect, useState, type ReactNode } from 'react';
import type { CurrentUser } from '@/api/client';
import { personalModules } from '@/config/personalModules';
import { useCurrentUser } from '@/hooks/useCurrentUser';
import { PersonalModulesContext } from '@/hooks/usePersonalModules';

const prefix = 'adversarygraph:module-view:v1:';
const empty = new Set<string>();

function preferenceKey(user: CurrentUser | undefined): string | undefined {
  if (!user) return undefined;
  if (!user.auth_enabled) return prefix + 'local';
  // Never key signed-in preferences by a mutable or non-unique display name.
  return user.user_id ? prefix + 'user:' + encodeURIComponent(user.user_id) : undefined;
}

function parseHidden(value: string | null): ReadonlySet<string> {
  try {
    const saved: unknown = JSON.parse(value ?? '[]');
    return Array.isArray(saved)
      ? new Set(personalModules.filter(module => saved.includes(module.key)).map(module => module.key))
      : empty;
  } catch {
    return empty;
  }
}

function loadHidden(key?: string): ReadonlySet<string> {
  try {
    return key ? parseHidden(window.localStorage.getItem(key)) : empty;
  } catch {
    return empty;
  }
}

function PreferenceScope({ storageKey, children }: { storageKey?: string; children: ReactNode }) {
  const [hidden, setHidden] = useState(() => loadHidden(storageKey));
  const [storageUnavailable, setStorageUnavailable] = useState(false);

  useEffect(() => {
    if (!storageKey) return;
    const sync = (event: StorageEvent) => {
      if (event.key === null || event.key === storageKey) setHidden(loadHidden(storageKey));
    };
    window.addEventListener('storage', sync);
    return () => window.removeEventListener('storage', sync);
  }, [storageKey]);

  function save(next: ReadonlySet<string>) {
    if (!storageKey) return;
    setHidden(next);
    try {
      if (next.size) window.localStorage.setItem(storageKey, JSON.stringify([...next]));
      else window.localStorage.removeItem(storageKey);
      setStorageUnavailable(false);
    } catch {
      setStorageUnavailable(true);
    }
  }

  return (
    <PersonalModulesContext.Provider value={{
      hidden,
      canCustomize: Boolean(storageKey),
      storageUnavailable,
      setVisible(module, visible) {
        const next = new Set(hidden);
        if (visible) next.delete(module);
        else next.add(module);
        save(next);
      },
      reset() { save(empty); },
    }}>
      {children}
    </PersonalModulesContext.Provider>
  );
}

export function PersonalModulesProvider({ children }: { children: ReactNode }) {
  const { data: user } = useCurrentUser();
  const key = preferenceKey(user);
  // A new account starts with its own state, even before any effects run.
  return <PreferenceScope key={key ?? 'unidentified'} storageKey={key}>{children}</PreferenceScope>;
}
