import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { authApi } from '@/api/client';

export function DeploymentModulesPanel() {
  const queries = useQueryClient();
  const modules = useQuery({ queryKey: ['deployment-modules'], queryFn: authApi.deploymentModules, retry: false });
  const update = useMutation({
    mutationFn: ({ key, enabled }: { key: string; enabled: boolean }) => authApi.updateDeploymentModule(key, enabled),
    onSuccess: async () => {
      await Promise.all([
        queries.invalidateQueries({ queryKey: ['deployment-modules'] }),
        queries.invalidateQueries({ queryKey: ['current-user'] }),
      ]);
    },
  });

  return (
    <section className="rounded border border-gray-700 bg-gray-900" aria-labelledby="deployment-module-title">
      <header className="border-b border-gray-700 p-4">
        <h2 id="deployment-module-title" className="font-semibold text-white">Deployment modules</h2>
        <p className="mt-1 text-xs text-gray-400">Enable or disable installed modules for the whole workspace. Data and access groups are preserved.</p>
      </header>
      {modules.isPending && <p className="p-4 text-sm text-gray-400" role="status">Loading modules…</p>}
      {modules.isError && <p className="p-4 text-sm text-red-300" role="alert">Module settings could not be loaded.</p>}
      {update.isError && <p className="p-4 text-sm text-red-300" role="alert">The module change was not saved.</p>}
      {modules.data && (
        <ul className="divide-y divide-gray-800">
          {modules.data.map(module => (
            <li key={module.key} className="flex flex-wrap items-center justify-between gap-3 p-4">
              <div>
                <p className="text-sm font-medium text-gray-100">{module.label}</p>
                <p className="mt-1 text-xs text-gray-400">{!module.installed ? 'Not in this deployment' : module.enabled ? 'Enabled' : 'Disabled'}</p>
              </div>
              {module.installed && (
                <button
                  type="button"
                  className="secondary-action"
                  disabled={update.isPending}
                  aria-label={`${module.enabled ? 'Disable' : 'Enable'} ${module.label}`}
                  onClick={() => update.mutate({ key: module.key, enabled: !module.enabled })}
                >
                  {module.enabled ? 'Disable' : 'Enable'}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
