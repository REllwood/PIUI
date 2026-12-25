import type { PackageLifecyclePort } from './resources.js';
import {
  PublicPackageManager,
  PublicSettingsManager,
  type PublicSettings,
  type PublicSettingsManagerInstance,
} from './public-sdk.js';

/**
 * Pi settings PIUI decides for every session. Packages and extensions load only
 * through ResourceRegistry, after the user has acknowledged their exact bytes.
 * Pi's cache warming would send paid requests while a session is idle and write
 * to its file outside a PIUI turn, which PIUI reports as an outside change.
 */
function sessionSettings(settings: PublicSettings): PublicSettings {
  const {
    packages: _packages,
    extensions: _extensions,
    npmCommand: _npmCommand,
    shellPath: _shellPath,
    shellCommandPrefix: _shellCommandPrefix,
    ...rest
  } = settings;
  return { ...rest, cacheWarming: 'off', enableAnalytics: false };
}

/**
 * The user's and the project's Pi settings as they are now, held in memory for
 * one session. Pi reads its storage again whenever it reloads resources or saves
 * a setting, and that discards anything set with `applyOverrides`, so the
 * decisions above have to live in the storage itself. Changes made during the
 * session stay in the session: PIUI keeps its own settings files.
 */
export function createSessionSettings(
  workspacePath: string,
  agentDir: string,
): PublicSettingsManagerInstance {
  const source = PublicSettingsManager.create(workspacePath, agentDir, { projectTrusted: true });
  const stored: Record<'global' | 'project', string> = {
    global: JSON.stringify(sessionSettings(source.getGlobalSettings())),
    project: JSON.stringify(sessionSettings(source.getProjectSettings())),
  };
  return PublicSettingsManager.fromStorage(
    {
      withLock(scope, update) {
        stored[scope] = update(stored[scope]) ?? stored[scope];
      },
    },
    { projectTrusted: true },
  );
}

/**
 * Package operations with Pi's `npmCommand` setting under control. Pi runs that
 * command just to look up where a global package lives, so discovery ignores it.
 * An operation whose risk the user acknowledged runs the user's own command, and
 * never one that a repository supplies.
 */
export function createPackageLifecycle(
  workspacePath: string,
  agentDir: string,
): PackageLifecyclePort {
  const settings = PublicSettingsManager.create(workspacePath, agentDir, { projectTrusted: true });
  const packages = new PublicPackageManager({
    cwd: workspacePath,
    agentDir,
    settingsManager: settings,
  });
  const userCommand = settings.getGlobalSettings().npmCommand ?? [];
  const ignoreCommand = () => settings.applyOverrides({ npmCommand: [] });
  const acknowledged = async <T>(operation: () => Promise<T>): Promise<T> => {
    settings.applyOverrides({ npmCommand: userCommand });
    try {
      return await operation();
    } finally {
      ignoreCommand();
    }
  };
  ignoreCommand();
  return Object.freeze<PackageLifecyclePort>({
    installAndPersist: (source, options) =>
      acknowledged(() => packages.installAndPersist(source, options)),
    update: async (source) => {
      await acknowledged(() => packages.update(source));
    },
    removeAndPersist: (source, options) =>
      acknowledged(() => packages.removeAndPersist(source, options)),
    getInstalledPath: (source, scope) => packages.getInstalledPath(source, scope),
    resolveExtensionSources: (sources, options) =>
      packages.resolveExtensionSources(sources, options),
  });
}
