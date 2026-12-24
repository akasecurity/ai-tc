# Step 1b, the question: share credential sightings

Only for a machine where the check in step 1b returned `askSightingShare: true`.

Before the options, state in your own words: this machine is attached to an
organization, and the question is whether to report the credentials AKA's
scans find here to that organization. Say what a sighting carries, exactly:
A credential sighting carries only a hash or ciphertext of the value, never the value itself.
While the organization rotates its sighting key, a sighting also carries hashes of the same value under the older key versions it still accepts, within the same consent.
Say that this answer covers credential sightings only: it changes nothing else
an attached machine sends, which is described in the dashboard's Settings. The
answer can be changed later on the dashboard's Settings page.

Ask it per the execution contract's decision rules: a conversational turn with
numbered options, waiting for the user's reply.

**Share credential sightings with your organization?** — "Report the credentials scans find on this machine to the organization it is attached to?"

Offer exactly two options, with **Don't share** as the default:

1. **Don't share** _(default)_ — "credential sightings stay on this machine"
2. **Share with my organization** — "report the credentials scans find here, as hashes or ciphertext"

Record the answer straight away and relay the AKA_SHOW line it prints:

```bash
# Share with my organization
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --sighting-share-consent grant

# Don't share (also clears any earlier grant)
node "${PLUGIN_ROOT:-$HOME/.gemini/config/plugins/aka-antigravity}/scripts/onboard.js" --sighting-share-consent revoke
```

Then go on with step 2 in `SKILL.md`.
