## Phase 7: Common Operator Detection (local behavioural similarity)

Phase 7 compares each scan with **your own** earlier scans by behaviour (not exact indicators) and reports similarity plus evidence confidence. It never identifies a person or group, and it never reads or changes the threat score or verdict. An optional, **off-by-default** contribution path lets a consenting user submit sanitised fingerprints for reviewer approval; it is not cross-user matching and nothing in the analyzer consumes shared data.

Deployment and operation notes:

- **Multi-user deployments must set `SIH26106_MULTIUSER=1`.** Without it every visitor shares one local database file, including Phase 7 profiles, the HMAC key, consent and review history. With it each session has a private database (a session with no identifiable id gets a throw-away one that persists nothing, and Phase 7 then reports that nothing was saved). Single-user local use needs no setting.
- If the per-user HMAC key is lost or damaged while profiles depend on it, history is reported as unavailable and is rebuilt only after an explicit, confirmed "Reset behavioural history".
- `SIH26106_OFFLINE=1` stops the scan path's optional outbound lookups (live IP geolocation, Tor exit-list refresh). Default: off.
- `SIH26106_OPERATOR_SHARED_INTEL` stays unset (off) unless you deliberately enable contributions. **Disabling contributions never disables withdrawal:** you can still withdraw earlier contributions and retry a failed withdrawal from the Common Operator panel (this needs a configured project and your signed-in session). A pending withdrawal is remembered with the consent generation it targets; confirming an older withdrawal never clears a newer one; consent you grant again later starts a new generation that an old withdrawal cannot touch.
- Withdrawal is reported honestly: "complete" is shown only when the server **and** this device are confirmed. If a newer consent period (for example renewed on another device) is active, a withdrawal from a device that does not know its own period removes older contributions but leaves the newer period active and says the withdrawal is not complete; it never revokes that newer consent.
- The Supabase SQL under `supabase/proposals/` is a proposal only. It has not been applied or executed anywhere and needs a test-project dry run and review first.
