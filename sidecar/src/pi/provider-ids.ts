/**
 * Providers Pi renamed. A user's Keychain entry and saved model choice still
 * carry the old id, and both have to keep working after an update.
 */
const FORMER_IDS: Readonly<Record<string, string>> = Object.freeze({
  azure: 'azure-openai-responses',
});

export function currentProviderId(providerId: string): string {
  const renamed = Object.entries(FORMER_IDS).find(([, former]) => former === providerId);
  return renamed ? renamed[0] : providerId;
}

export function formerProviderId(providerId: string): string | undefined {
  return Object.hasOwn(FORMER_IDS, providerId) ? FORMER_IDS[providerId] : undefined;
}
