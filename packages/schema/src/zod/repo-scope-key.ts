/**
 * Whether a scope key names a repository: it holds a `/`, and no `:` comes
 * before its first `/`. A repository key is `host/owner/repo`; an account key and
 * an agent key start with a provider or a prefix and a colon, so neither is one,
 * and neither is ever sent as a repository's name.
 */
export function isRepoShapedScopeKey(key: unknown): boolean {
  if (typeof key !== 'string') return false;
  const slash = key.indexOf('/');
  if (slash === -1) return false;
  const colon = key.indexOf(':');
  return colon === -1 || colon > slash;
}
