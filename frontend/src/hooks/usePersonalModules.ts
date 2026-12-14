import { createContext, useContext } from 'react';
import type { PersonalModuleKey } from '@/config/personalModules';

type Preferences = {
  hidden: ReadonlySet<string>;
  canCustomize: boolean;
  storageUnavailable: boolean;
  setVisible: (module: PersonalModuleKey, visible: boolean) => void;
  reset: () => void;
};

export const PersonalModulesContext = createContext<Preferences>({
  hidden: new Set<string>(),
  canCustomize: false,
  storageUnavailable: false,
  setVisible: () => {},
  reset: () => {},
});

export function usePersonalModules() {
  return useContext(PersonalModulesContext);
}
