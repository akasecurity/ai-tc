/**
 * PreToolUse — fires before a tool call executes.
 *
 * stdin:  { toolCall: { name, args }, stepIdx, conversationId, workspacePaths,
 *           transcriptPath, artifactDirectoryPath }
 * stdout (exit 0):
 *   {"decision":"deny","reason":"..."} → the tool call is blocked (also when
 *                                        a field is too large to scan in time)
 *   {"decision":"allow"}               → the call runs unchanged
 *
 * There is no `updatedInput` equivalent, so a redact policy DENIES rather than
 * masking in place — see pre-tool-use-decision.ts.
 *
 * FAIL-OPEN ON A HOST THAT CAN FAIL CLOSED: Antigravity before 1.5.25 reads a
 * non-zero exit, a killed hook, or an unparseable payload as a `deny` on every
 * tool call; from 1.5.25 on the call runs. A failing hook is therefore not
 * fail-open here the way it is on Claude Code and Codex — `runHookFailOpen`
 * writes an explicit {"decision":"allow"} on every error path, including a throw
 * and the watchdog.
 */
import { createPluginRuntime, loadConfig } from '@akasecurity/plugin-sdk';
import { SOURCE_TOOL } from '@akasecurity/schema';

import { screenMarker } from '../hook-notice.ts';
import { HOOK_SCAN_DEADLINE_MS, largeInputBound } from './large-input.ts';
import { ALLOW, decideInputPointerDeny, SCANNABLE_FIELDS } from './pre-tool-use-decision.ts';
import { inputTexts, scanCall } from './scan-input.ts';
import {
  callMetadata,
  captureScopeKey,
  getString,
  parseJson,
  readStdin,
  readToolCall,
  runHookFailOpen,
  spawnFailOpenCount,
  targetPathOf,
} from './shared.ts';
import {
  claimStoreDegradedWarning,
  openGateway,
  storeDegradedMessage,
  warnIfStoreRedirected,
} from './store-health.ts';

async function main(): Promise<unknown> {
  const input = parseJson(await readStdin());
  if (!input) return ALLOW;

  const call = readToolCall(input);
  if (!call) return ALLOW;
  // Object.hasOwn, not a bare index: the tool name is host-supplied, and
  // `__proto__` would otherwise resolve to Object.prototype rather than miss.
  const fields = Object.hasOwn(SCANNABLE_FIELDS, call.name)
    ? SCANNABLE_FIELDS[call.name]
    : undefined;
  if (!fields) return ALLOW;

  // A model-echoed vault pointer in text that EXECUTES is decided before the
  // secret scan (and before the store is even opened): this plugin never
  // substitutes pointers, so an ungranted pointer must deny outright rather
  // than run as literal text. Pointers reach Antigravity from the same
  // machine's vault surfaces (the Claude Code plugin, the wizard's history
  // scrub).
  const pointerDeny = decideInputPointerDeny(call.name, call.args, fields);
  if (pointerDeny) return pointerDeny;

  const config = loadConfig();
  // The health and setup screens report whether this hook is on, and it is their
  // own command that shows it (see ../hook-notice.ts).
  const markAnswered = screenMarker(config.dataDir, getString(input, 'conversationId'), call);
  // A symlinked store path redirects the corpus without failing anything;
  // say so once per session (stderr, so the stdout contract is untouched).
  warnIfStoreRedirected(config, getString(input, 'conversationId'));
  const opened = openGateway(config);
  if (opened.gateway === null) {
    // Nothing is scanned or recorded with no store. PreToolUse has no message
    // channel of its own (the payload carries `reason`, which accompanies a
    // deny), so the once-per-session notice goes to stderr rather than being
    // smuggled into an allow the host may not surface.
    if (
      claimStoreDegradedWarning(config.dataDir, getString(input, 'conversationId'), opened.error)
    ) {
      process.stderr.write(
        `[aka] ${storeDegradedMessage(config.dbPath, opened.error, 'tool call')}\n`,
      );
    }
    return ALLOW;
  }
  const gateway = opened.gateway;
  // A field at or above the large-input threshold is scanned under a deadline
  // shared by every field of this call, and refused if that scan does not
  // finish (see large-input.ts). The loop over the texts has limits of its own
  // (see scan-input.ts).
  const runtime = createPluginRuntime(gateway, config.settings, {
    dataDir: config.dataDir,
    largeInput: largeInputBound(HOOK_SCAN_DEADLINE_MS),
  });

  // A file write is durable content the agent authors, recorded as
  // 'code_change' with the default persist ('always' — the at-rest trail the
  // re-scan resolver reconciles against). A shell command is text the host acts
  // on, recorded as 'tool_use' at persist 'with-findings': this hook sees every
  // command, and 'always' would copy that whole stream into the store to trail
  // the enforcement decisions that are the point of the kind. Same split as
  // Claude Code's Write/Edit vs Bash.
  const kind = call.name === 'run_command' ? 'tool_use' : 'code_change';
  const targetFile = targetPathOf(call.args);
  const metadata = callMetadata(input, call.name, targetFile);
  // A target is keyed by the checkout that holds it, whatever root it sits under
  // or none, never by the first root the slug above comes from; a relative one
  // is read against the one root there is, and with several roots it has no key.
  // A run_command names no path and is keyed only when every root agrees. See
  // captureScopeKey. Beside the metadata, never inside it: the key is a local
  // attribute and the metadata is a wire shape.
  const scopeKey = captureScopeKey(input, targetFile);

  const output = await scanCall(
    runtime,
    { kind, sourceTool: SOURCE_TOOL.Antigravity, metadata, scopeKey },
    { name: call.name, texts: inputTexts(call.args, fields) },
  );
  if (output.decision !== 'deny' && runtime.ranWithoutRules()) spawnFailOpenCount('rules-skipped');
  markAnswered(output);
  return output;
}

await runHookFailOpen(main, 'pre-tool-use-threw', ALLOW);
