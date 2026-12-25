import { readFile } from 'node:fs/promises';
import type { PublicModelRuntimeInstance } from './public-sdk.js';

/**
 * Whether models.json may hold a `!command` value. Pi runs such a key or header
 * in a shell, and PIUI has no acknowledgement step for it. The test reads the
 * text, not the parsed file, so Pi's comment syntax cannot hide a value from it.
 * A commented-out command counts too: a false alarm is the safe mistake.
 */
export async function namesShellCommand(modelsPath: string): Promise<boolean> {
  let text: string;
  try {
    text = await readFile(modelsPath, 'utf8');
  } catch (error) {
    // Pi treats a missing file as empty. One that cannot be read is left out.
    return (error as NodeJS.ErrnoException).code !== 'ENOENT';
  }
  return /"(?:!|\\u0021)/u.test(text);
}

/**
 * Pi reads models.json again on every refresh. Once the file names a shell
 * command, the runtime keeps the providers it already has.
 */
export function guardModelsConfig(runtime: PublicModelRuntimeInstance, modelsPath: string): void {
  const refresh = runtime.refresh.bind(runtime);
  runtime.refresh = async (options) =>
    (await namesShellCommand(modelsPath))
      ? { aborted: false, errors: new Map() }
      : refresh(options);
}
