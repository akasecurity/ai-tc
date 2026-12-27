// The types of hooks/engine.js, which build/engine.mjs writes from
// src/mod/engine-entry.ts: what hooks/mod.ts imports from it, and the types those
// signatures name.
// test/mod/engine-declarations.test.ts holds these to that source.

export type ViewSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface ViewFinding {
  id: string;
  at: number;
  ruleId: string;
  label: string;
  category: string;
  severity: ViewSeverity;
  action: string;
  where: string;
  pointer?: string;
}

// Keeps the symbol below out of what the module exports.
export {};
declare const modPolicy: unique symbol;

/** What {@link parseModPolicy} returns; only the engine reads inside it. */
export interface ModPolicy {
  readonly [modPolicy]: never;
}

export interface PromptPlan {
  text: string;
  values: string[];
  secret?: boolean;
}

export interface PointerWant {
  token: string;
  shielded: boolean;
}

export interface RenderedBlock {
  component: string;
  requestId: string;
  isFirstOfReply: boolean;
}

export declare function parseModPolicy(text: string): ModPolicy | null;
export declare function planPromptWith(text: string, policy: ModPolicy | null): PromptPlan;
export declare function planRowWith(text: string, policy: ModPolicy | null): PromptPlan;
export declare function toolCallNeedsHelper(
  toolName: string,
  toolInput: Record<string, unknown>,
  policy: ModPolicy | null,
): boolean;
export declare function createReplySlots(
  blocksHeld?: number,
  repliesHeld?: number,
): (block: RenderedBlock) => (token: string) => boolean;
export declare function revealPointers(
  text: string,
  draw: (want: PointerWant) => { text: string; revealed: boolean } | null,
  slot: (token: string) => boolean,
): { text: string; wanted: PointerWant[] };
export declare function parseFindingRecord(value: unknown): ViewFinding | null;
export declare function parseFindingsJsonl(text: string): ViewFinding[];
export declare function mergeFindings(
  held: readonly ViewFinding[],
  incoming: readonly ViewFinding[],
  cap?: number,
): ViewFinding[];
export declare function bandFindings(
  all: readonly ViewFinding[],
  now: number,
  windowMs?: number,
): { shown: ViewFinding[]; more: number };
export declare function severityStyle(severity: ViewSeverity): {
  color: 'error' | 'warning' | 'suggestion' | 'inactive';
  word: string;
};
export declare function chipText(f: ViewFinding): string;
export declare function statusText(all: readonly ViewFinding[], mode: 'in-place'): string;
