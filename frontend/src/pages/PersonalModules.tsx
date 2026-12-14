import { availablePersonalModules } from '@/config/personalModules';
import { useCurrentUser } from '@/hooks/useCurrentUser';
import { usePersonalModules } from '@/hooks/usePersonalModules';

export function PersonalModules() {
  const { data: user, isPending, isError } = useCurrentUser();
  const { hidden, canCustomize, storageUnavailable, setVisible, reset } = usePersonalModules();
  const available = availablePersonalModules(user);

  return (
    <section className="mx-auto w-full max-w-3xl space-y-5 p-6">
      <header>
        <h1 className="text-2xl font-semibold text-gray-100">My modules</h1>
        <p className="mt-2 text-sm text-gray-400">
          Choose which available modules appear in your sidebar and Discover. Preferences are saved in this browser
          {user?.auth_enabled ? ' for your account' : ''}. They don’t change anyone’s access or workspace settings.
        </p>
      </header>
      {isPending && <p className="text-sm text-gray-400" role="status">Loading available modules…</p>}
      {isError && <p className="text-sm text-red-300" role="alert">Could not load available modules. Refresh and try again.</p>}
      {storageUnavailable && <p className="text-sm text-amber-300" role="status">Browser storage is unavailable. Changes apply until reload.</p>}
      {user && !canCustomize && <p className="text-sm text-gray-400">This session can’t save account-specific module preferences.</p>}
      {user && available.length === 0 && <p className="text-sm text-gray-400">No configurable modules are available to this account.</p>}
      {canCustomize && available.length > 0 && (
        <>
          <fieldset className="divide-y divide-gray-800 rounded border border-gray-700 bg-gray-950">
            <legend className="sr-only">Show modules in my view</legend>
            {available.map(module => (
              <label key={module.key} className="flex cursor-pointer items-center gap-3 p-4 text-sm text-gray-100 hover:bg-gray-900">
                <input
                  type="checkbox"
                  checked={!hidden.has(module.key)}
                  onChange={event => setVisible(module.key, event.target.checked)}
                />
                {module.label}
              </label>
            ))}
          </fieldset>
          <button type="button" className="secondary-action disabled:opacity-40" disabled={!hidden.size} onClick={reset}>
            Reset my view
          </button>
        </>
      )}
    </section>
  );
}
