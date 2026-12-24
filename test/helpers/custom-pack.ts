/**
 * A custom pack with one regex rule, for a case that needs a rule the runtime
 * treats as unverified: only such a rule is time-checked and scanned in the
 * worker, so only such a rule is left out when there is no worker.
 */
export const CUSTOM_PACK = {
  namespace: 'e2e-custom',
  packId: 'marker',
  version: '1.0.0',
  name: 'Custom marker pack',
  rules: [
    {
      specVersion: 1 as const,
      id: 'e2e-custom/marker',
      name: 'Custom marker',
      category: 'secret' as const,
      severity: 'high' as const,
      matcher: { type: 'regex' as const, pattern: 'ZQXJ[0-9]{8}', flags: 'g' },
      examples: ['ZQXJ12345678'],
    },
  ],
};

/**
 * Store a passed time check for the custom rule, for a control that needs the rule
 * to run with its worker: measuring it there depends on how busy the machine is.
 */
export function trustCustomRule(
  db: {
    ruleProbeCache: {
      setVerdict: (ruleKey: string, verdict: 'safe', worstProbeMs: number) => void;
    };
  },
  ruleKey: (rule: (typeof CUSTOM_PACK.rules)[number]) => string | undefined,
): void {
  for (const rule of CUSTOM_PACK.rules)
    db.ruleProbeCache.setVerdict(ruleKey(rule) ?? '', 'safe', 1);
}

/** A value {@link CUSTOM_PACK}'s rule matches and no bundled rule does. */
export const CUSTOM_VALUE = 'ZQXJ12345678';
