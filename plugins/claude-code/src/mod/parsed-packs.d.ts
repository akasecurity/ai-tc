// The rule data, resolved by build/engine.mjs to hooks/engine-rules.js.
declare module 'aka:parsed-packs' {
  import type { ActionTaken, Rule } from '@akasecurity/schema';

  export const PARSED_DATA: {
    packs: readonly { packId: string; rules: Rule[] }[];
    // The action a fresh install enforces for each bundled rule id, left out when
    // it is 'log'.
    actions: Readonly<Record<string, ActionTaken>>;
    // The source of the vault pointer pattern, from @akasecurity/schema.
    pointerPattern: string;
    // The most values one message reveals, from @akasecurity/schema.
    revealCap: number;
  };
}
