import type { CurrentUser } from '@/api/client';
import { hasModule, hasPermission } from '@/hooks/useCurrentUser';

export const personalModules = [
  { key: 'threat_radar', label: 'Threat Radar', route: '/threat-radar', detail: 'Review signals, evidence, and cases.' },
  { key: 'ioc_investigation', label: 'IOC Investigation', route: '/ioc-investigation', detail: 'Investigate public indicators with passive sources.' },
  { key: 'malware_analysis', label: 'Malware Analysis', route: '/malware-analysis', detail: 'Static sample triage and reports.' },
  { key: 'virustotal', label: 'VirusTotal Lookup', route: '/virustotal', detail: 'Look up approved indicators without submitting samples.' },
  { key: 'asset_surface', label: 'Asset Surface', route: '/asset-surface', detail: 'Assess supplied asset inventories.' },
  { key: 'emb3d', label: 'EMB3D', route: '/emb3d', detail: 'Map embedded-device properties to threats.' },
] as const;

export type PersonalModuleKey = (typeof personalModules)[number]['key'];

export function availablePersonalModules(user: CurrentUser | undefined) {
  if (!hasPermission(user, 'run_analysis')) return [];
  return personalModules.filter(module => hasModule(user, module.key));
}
