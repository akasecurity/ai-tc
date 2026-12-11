import type { ActionInputFailure, ConnectionRefusal, ManagedSettingKey } from '@akasecurity/schema';
import { connectionRefusalMessage } from '@akasecurity/schema';

// The refusal wording the settings Server Actions return.
//
// It lives HERE rather than inside the `'use server'` module for one reason:
// every export of a `'use server'` file must be an async Server Action, so a
// message formatter defined there is reachable only by performing the whole
// write it describes — and the administrative-lock branch needs a managed file
// at an absolute OS path no test can redirect. Moving the formatting out makes
// both branches ordinary pure functions with ordinary tests, and leaves the
// actions holding only the decision about WHICH one applies.

/**
 * A payload that did not arrive in the shape the action's schema declares.
 *
 * The message names the SCHEMA'S key, never the payload. A field arriving as
 * the wrong type is still whatever the caller sent — which on this surface can
 * be a credential the user pasted into the wrong box — so nothing derived from
 * it may reach the message describing its rejection. Zod's own issue messages
 * are excluded for the same reason.
 *
 * It branches on `wrongType` rather than always naming the type, because the
 * parse is generic over any schema: a `.min()` added to one of these fields
 * would reject a value that IS the right type, and "did not arrive as expected"
 * would then be a false diagnosis pointing at the wrong fix.
 */
export function malformedInput(failure: ActionInputFailure): string {
  if (failure.field === null) {
    return 'The request did not arrive in the expected shape — reload the page and try again.';
  }
  return failure.wrongType
    ? `The '${failure.field}' field did not arrive as expected — reload the page and try again.`
    : `The '${failure.field}' field was not in the expected form — reload the page and try again.`;
}

/**
 * An administrator has pinned one of the fields this write touches.
 *
 * Worded as a decision rather than a failure: retrying will not help, and the
 * user has done nothing wrong. The field names come from the schema's own
 * `ManagedSettingKey` enum — the caller cannot influence them, because a key
 * only reaches this list by being present in BOTH the administrator's locked
 * set and the writer's own derived key list.
 */
export function managedRefusal(fields: readonly ManagedSettingKey[]): string {
  return `Your organization manages ${fields.join(', ')} on this machine, so the change was not saved.`;
}

/** How to keep a locked name on this page — see connectionRefusal. */
const ATTACH_KEEP_NAME_HINT = 'Attach with the name it already has, as this page shows it.';

/**
 * An attach or detach refused before anything was written, because an
 * administrator locked or pinned where this machine's connection stays. An attach
 * asks again once its key is verified, so the same refusal can follow that check,
 * which sends the key to the deployment and nothing else.
 *
 * The decision is worded by `connectionRefusalMessage`, the same sentence
 * `aka attach` and `aka detach` refuse with. The one addition is this page's own:
 * an attach that left the name off a connection whose name a lock freezes is
 * told to keep it with the name field, where the terminal names its flag.
 */
export function connectionRefusal(refusal: ConnectionRefusal): string {
  const sentence = connectionRefusalMessage(refusal);
  return refusal.reason === 'label-required' ? `${sentence} ${ATTACH_KEEP_NAME_HINT}` : sentence;
}

/** The store could not be written at all — a fault, unlike the refusals above. */
export const SETTINGS_WRITE_ERROR = 'Could not write settings.json.';

/** A Cowork import turned on where its background job cannot run. */
export const COWORK_IMPORT_UNAVAILABLE =
  'The Cowork import runs on macOS once Claude Desktop has Cowork sessions on this machine.';

/** The Cowork import turned on where no `aka` command resolves for its background job to run. */
export const COWORK_CLI_NOT_FOUND =
  'The Cowork import needs the `aka` command on PATH to run in the background. ' +
  'Install the AKA CLI, then try again, or run `aka cowork enable`.';

/** The Cowork import was turned on, and its background job could not be installed. */
export const COWORK_JOB_NOT_INSTALLED =
  'The Cowork import is on, but its background job could not be installed. ' +
  'Try again, or run `aka cowork enable`.';

/** The Cowork import was turned on, and launchd refused to load its background job. */
export const COWORK_JOB_NOT_RUNNING =
  'The Cowork import is on, but its background job is not running: launchd refused to load ' +
  'it, so nothing is imported on schedule. Try again, or run `aka cowork enable`.';

/** The Cowork import was turned off, and its background job could not be removed. */
export const COWORK_JOB_NOT_REMOVED =
  'The Cowork import is off, but its background job could not be removed. ' +
  'Run `aka cowork disable` to remove it.';

/**
 * A save that turned the account grant off, and then could not delete the record
 * of accounts already seen. The grant is off and the host adds nothing more, so
 * the sentence says so and names the command that deletes the record.
 */
export const WEB_CHAT_ACCOUNTS_NOT_CLEARED =
  'Account recording is off, but the list of accounts already seen could not be deleted. ' +
  'Run `aka extension account --off` to delete it.';

/**
 * The three refusals `attachToControlPlane` adds.
 *
 * None of them interpolates anything the caller supplied. That is the point:
 * this action is the one on this surface that handles a credential, and every
 * string here is rendered straight into the page. "Help the user spot their
 * typo" is the well-meaning change that would put a run of the key on screen,
 * so the wording carries no value at all — the field, never its contents.
 */
export const ATTACH_KEY_MISSING = 'Enter the access key to attach.';

/**
 * Worded as a refusal to send rather than a failed send, because nothing has
 * been sent yet — this is checked before the key reaches the wire.
 */
export const ATTACH_ENDPOINT_INSECURE =
  'That endpoint is not secure, so the access key was not sent. Use an https:// address (http:// is accepted only for a deployment on this machine).';

/**
 * One string for every verification failure, and the ambiguity is deliberate.
 *
 * A wrong key, a revoked key, a key of the wrong KIND, a typo'd host, a DNS
 * failure and a timeout are not distinguishable to this surface without either
 * forwarding the cause — which can carry the endpoint or a response body into
 * the page — or probing further on the user's behalf. It names the three things
 * a user can actually check instead.
 *
 * The kind is named because it is the one cause a user cannot otherwise guess:
 * an `ingest` key authenticates but carries no policy read, so it fails here
 * looking exactly like a bad key.
 */
export const ATTACH_VERIFY_FAILED =
  'That key was not accepted by the deployment, so nothing was changed. Check the address, that the key has not been revoked, and that it is a plugin key rather than an ingest key.';

/**
 * Detach removed the descriptor but could not remove the credential file.
 *
 * Its own string rather than SETTINGS_WRITE_ERROR, because by the time this can
 * happen settings.json has already been written correctly — blaming it would
 * send the user to look at the wrong file while the actual problem, a live
 * access key still on disk, went unnamed. The machine IS detached; what is left
 * is a file to delete, so the wording asks for that rather than a retry.
 */
export const DETACH_CREDENTIAL_STUCK =
  'This machine is now standalone, but its saved access key could not be deleted from ~/.aka/settings/control-plane-credential.json. Delete that file, or revoke the key in your deployment.';

/**
 * The credential file could not be written, so the attach stopped before it
 * began.
 *
 * Its own string rather than SETTINGS_WRITE_ERROR, and for the mirror of
 * DETACH_CREDENTIAL_STUCK's reason: this failure happens BEFORE settings.json is
 * touched, so blaming that file sends the user to inspect one that is fine while
 * the one that actually failed goes unnamed. Nothing was changed, which is worth
 * saying outright — the alternative reading is a half-finished attachment.
 */
export const ATTACH_CREDENTIAL_UNWRITABLE =
  'The access key could not be saved to ~/.aka/settings, so nothing was changed. Check that the directory exists and is writable.';

/**
 * An attach whose settings were saved ahead of its credential, and whose
 * credential then could not be saved.
 *
 * The settings go first only where a stop between the two writes would pair the
 * new credential with an enrolled list or a history grant the finished attach
 * replaces (`writesSettingsFirst`, the rule `aka attach` uses): a machine-wide
 * attach over a credential that is, or may be, a personal device's, or over no
 * credential file beside settings that still carry a list or a grant; and a
 * scoped attach that does not keep the list stored beside it, over settings that
 * carry a list or a grant, and not over a usable machine-wide credential. The
 * settings then hold no list (machine-wide) or an empty one (scoped), and they
 * are not put back, because that would take another settings write that can fail
 * too. Beside them, the credential the machine already had is untouched, and so
 * is the identity record kept beside it, which is written only after both writes
 * land. A scoped credential for this deployment has no repository or account
 * enrolled, but it still sends its device report and the Claude Code and Codex
 * sessions of any work subscription it recognises, one first signed in after the
 * failure included, because the identity record beside it still matches that
 * credential.
 * A file that cannot be used or a credential for another deployment sends
 * nothing, and with no credential file there is nothing to send with.
 *
 * Recognition is on after a machine-wide attach fails this way: the settings
 * write drops the stored scope record, and the opt-out
 * (`aka unenroll --work-subscriptions`) lives in that record. A scoped attach
 * carries the opt-out over only from a readable record that names this
 * deployment, so the refusal says the failure may have turned recognition back on.
 * The command refuses on a machine an administrator governs, so the refusal
 * offers it only where none does.
 *
 * The last sentence is there because that scoped key survives the failed write,
 * and enrolling a repository or an account under it would send that repository
 * or account. It names no attach command, as this page's other "Attach it again"
 * notices (the stored key missing, or unusable) name none: the settings read
 * attached now, so the page shows no attach form, and on a machine an
 * administrator governs a detach is refused as well, so no step on this page is
 * the way back for every machine.
 */
export const ATTACH_CREDENTIAL_NOT_SAVED_AFTER_SETTINGS =
  'The settings were saved, but the access key could not be saved to ~/.aka/settings, so the attach did not finish. The enrolled list is cleared. If this machine already held an access key for this deployment that AKA can use, it still sends the device report and the Claude Code and Codex sessions of any work subscription it recognises. This failure may have turned that recognition back on if you had turned it off; where no administrator manages this machine, aka unenroll --work-subscriptions turns it off again. Attach it again before enrolling a repository or an account.';

/**
 * Added to a failed attach's refusal when the credential file could not be put
 * back as the machine held it before, so the refusal does not read as "nothing
 * changed". Neither names the key or anything the file held.
 *
 * ATTACH_ROLLBACK_LOST: the earlier file could not be read at all (a symbolic
 * link, or a file that would not open), so there were no bytes to put back, and
 * the key this attach saved had already replaced it. That key is removed as
 * well, so the machine is left with no credential file.
 *
 * ATTACH_ROLLBACK_FAILED: putting the earlier file back failed part-way, or, when
 * the machine held none, removing the one this attach wrote did.
 */
export const ATTACH_ROLLBACK_LOST =
  'The access key file this machine had before could not be read, so it could not be put back, and it is gone.';

export const ATTACH_ROLLBACK_FAILED =
  'The access key file on this machine could not be put back as it was before this attempt, so it may differ from what it was.';

/**
 * The endpoint is not a URL at all — a different fault from an insecure one.
 *
 * `isSafeEndpoint` answers false for both, so without this split the likeliest
 * typo of all (a bare host, which is how people write one) is told to use an
 * https address, which is approximately right by luck, while genuine garbage is
 * told the same thing and sent to a fix that cannot help.
 */
export const ATTACH_ENDPOINT_UNPARSEABLE =
  'That does not look like a web address. Include the scheme, as in https://aka.example.com.';

/**
 * A label the user typed that the shape refuses.
 *
 * Named separately from malformedInput because that string tells the reader to
 * reload the page — right for a payload only a stale client produces, wrong for
 * a value they just typed, since reloading loses the endpoint and key with it
 * and changes nothing about the label.
 */
export const ATTACH_LABEL_INVALID =
  'That name cannot be used: it must be under 200 characters and contain no control characters. It is shown in `aka status`, where an escape sequence could hide part of what that reports.';

/**
 * An attach that names no mode, on a machine holding a credential this build
 * cannot settle the mode from.
 *
 * That credential is either a file this build cannot read, which may be a scoped
 * credential a newer build wrote, or a scoped credential for another deployment.
 * Attaching machine-wide over either because nobody named a mode would widen
 * what the machine sends without anyone deciding to.
 *
 * ONLY THERE. With no mode named, a machine with no credential file, or with a
 * usable machine-wide one, attaches machine-wide, as every attach did before the
 * choice existed, and, on a machine no administrator governs, a personal device
 * re-attaching to the same deployment stays one. The form is what asks a user to
 * choose; this action refuses only where a machine-wide write could widen a
 * machine that may be scoped.
 *
 * Two callers can meet it on such a machine. A client that predates the choice
 * sends no mode. And the form sends none on a machine an administrator governs,
 * where it offers no choice: if that hold lifted before the form was submitted,
 * the page still on screen has no choice to make and cannot follow the refusal
 * until it is reloaded, so the copy says to reload.
 */
export const ATTACH_MODE_REQUIRED =
  'This machine already holds an access key that may make it a personal device (one for another deployment, or one this version of AKA cannot read), so its mode cannot be chosen for you. Reload the page, choose whether this is a personal or an organization device, then attach again.';

/**
 * An attach whose key was verified, and then found the machine's credential
 * changed.
 *
 * The mode is decided from the credential read before the key goes out, and the
 * reply can take seconds. If a terminal `aka attach` (or another dashboard)
 * attached, re-attached or detached this machine in that time, writing what was
 * decided could widen a personal device, narrow a machine-wide attachment, or
 * replace its enrolled list with an empty one, with nobody asked about any of
 * it. It is also the answer when an administrator's hold that settled the mode
 * lifted in that time: the page that sent no mode was rendered under the hold and
 * offered no choice. Nothing is written; reloading shows the machine as it stands
 * now.
 */
export const ATTACH_CHANGED_WHILE_WAITING =
  "This machine's connection changed while your key was being checked, so nothing was written over it. Reload the page to see how it stands now, then attach again if you still want to.";

/**
 * The four refusals `syncNow` adds.
 *
 * The first three re-state a gate the panel has already applied, and they exist
 * because a Server Action is an HTTP POST: a client that has been open since
 * before a detach, a revoked key or a withdrawn grant can still send one, and
 * the answer must be a sentence rather than a pass that starts and dies.
 *
 * The last two are the only thing this surface can ever learn about a pass it
 * asks for. The child is detached, so a pass that STARTS is never heard from
 * again here — which makes "it did not start" the whole of what there is to
 * report, and makes saying whether a retry could help the useful half.
 */
export const SYNC_NOT_ATTACHED =
  'This machine is not attached to a deployment, so there is nothing to send to.';

/**
 * Worded as a setting rather than a fault: nothing is broken, and the fix is a
 * decision the user makes on this page.
 */
export const SYNC_NOT_GRANTED =
  'Existing activity is not shared with your deployment. Change that above to start sending it.';

export const SYNC_KEY_UNUSABLE =
  'This machine cannot use its key for your deployment, so a pass would send nothing. Re-attach to repair it.';

/**
 * No `aka` command to re-invoke — a dashboard started by a runner that resolves
 * no entry script.
 *
 * Says a retry will not help, because on this install it never will, and says
 * what still runs without this button so the reader does not read it as data
 * loss. Both halves matter: the queue is intact either way.
 */
export const SYNC_NO_CLI_ENTRY =
  'This dashboard could not find the aka command it would run, so no pass was started here. Nothing was lost — what is queued stays queued, and a pass still runs when a session starts.';

/**
 * The breaker is open, so a pass would decline before it opened the store.
 *
 * Checked here rather than left to the pass because the pass is DETACHED: its
 * refusal reaches nothing, and the button would appear to do nothing at all —
 * which is exactly the report this panel was built to answer. The cooldown is
 * short and self-clearing, so the wording asks for a wait rather than an
 * action, and says the queue is intact for the same reason the two below do.
 */
export const SYNC_PAUSED =
  'Sending is paused after repeated failures and resumes on its own. Nothing was lost — what is queued stays queued.';

/** The spawn itself failed — unlike the above, worth trying again. */
export const SYNC_SPAWN_FAILED =
  'A sync pass could not be started just now. Nothing was lost — what is queued stays queued. Try again in a moment.';
