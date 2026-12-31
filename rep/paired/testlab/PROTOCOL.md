# Lab 2: first-probe audit, fixed before collection (not registered publicly)

This is an intentionally faulty *test controller*, not an Android exploit.
Use only the two new, signature-linked lab apps and synthetic X (911 bytes).
On shiba use the current userdebug boot, no root, no personal paths, no other
apps, no OS changes. Check package absence, APK hashes, distinct UIDs and
identity; remove only our installs. Target three instrumentation sessions.
If feasible repeat the exact APKs and schedules in a dedicated fresh Cuttlefish
guest on the lab image. Report partial runs and failures separately. Never
pool hardware, guest, earlier captures, or offline loss projections.

Task: the client's first X attempt after a *logical* revoke should return
SecurityException (D), not a successful digest-verified read (R). Ground truth
uses the retained first outcome, not inferred order. No claim about kernel
timing, malicious forgery or data leakage. A request group is a known interval
of w=2,4,8 planned attempts. Within each session, 12 blocks of all 12
combinations of width and grant schedule. Shuffle within blocks by Java
Random(72600 + session). Sessions 1,2,3. Same random order for both platforms.
Reset X to granted before each group. All operations use public APIs.
Set grant before attempt 1, await its synchronous finish and callback submission,
then set grant for all remaining attempts and submit them to the worker pool.
Schedules: DD revoke and keep revoked; RD delay revocation until after the first;
DR revoke then regrant early; RR omit revocation entirely. D and R here denote
the *intended* responses given the controlled grant. Record four independent
permission/counter snapshots per group (reset, first, rest, end); no filtering
by success. Read count, digest and permission must agree; report deviations.

Write actual Android Log.i records under a dedicated random run token and tag,
capture by streamed logcat threadtime, without clearing logcat. Starts S, worker
ends E, eager notifications A and batch notifications B. A and B run in
different pools; B waits on a width-sized barrier for all submissions before
logging. No explicit delay or permutation. Event order = caller's monotonic
sample at the recording site, not text line order. Call-specific ticket,
original TID, digest and full linkage in a separate private file; B additionally
emits a first flag. Assert all emitted rows have corresponding collector
records or explicitly count gaps. A and B are two observers of the same
open, not separate trials. The private file validates logging and projections;
never use the hidden linkage as a matcher feature.

Compare first-end heuristic (by timestamp), identity-only by timestamps,
unanimity over possible outcomes by timestamps, end thread (when valid),
propagated first marker and unique ticket. Score identity mistakes, decidable
groups, false passes / actual first reads and false failures / actual first
denials. Show per-session as well as combined counts. No IID claim. Retain
mixed vs unanimous groups and negative controls. Secondary offline stress:
remove one result at a time from each batch (keep all starts), explicitly
allow missing targets. Compare time-only vs retained tag. Test a query-specific
rank witness and calculate logical metadata, not actual serialized costs.
All loss is deliberate and post-collection. No system or exploit testing.
Reference cohorts unchanged. Any post hoc extensions must be labeled separately.
