# SEC audit: device follow-up, local plan before pilot
Two authorized devices: shiba Android 16 userdebug, cubs Android 17 user. Owner user only.
No root, reboots, policy changes, user files or global log clearing. New signature-paired
org.sec27.duet APKs, private synthetic X (911 bytes), ephemeral install, verify APK digests
and distinct UIDs, remove our own APKs only. Pilot session 0 never enters the main results.
Record all failures separately. No stopping by observed effect. No pooling phones.

Overlap: three instrumentation sessions per phone; each 36 shuffled blocks of
RD4, RD8, DR4, DR8 (seed 91200 + session). No warm-up exclusion. Target the earliest
actual worker start, not submission index. Submit two opens without waiting between them.
After both workers finish and enqueue reporting tasks, switch the owner's native grant
and check it, then submit remaining opens. RD means two reads then denials; DR the reverse.
This deliberately schedules two waves, not an uncontrolled revocation race. No sleep or
reporting gate inside these bursts. Verify overlap of descriptor call intervals separately
from whole-operation overlap. Report all groups, including non-overlaps.
Endpoints: worker result E after read/hash or SecurityException, immediate executor A,
native ContentObserver O (application publishes one notification per result in A,
only group and outcome, no per-request ID). Not a system access decision. Observe
AppOps during this workload separately, without assuming coverage or a binary result.
Wait only at end of session for O delivery; check multiplicity and outcome counts.
Always separate incomplete or inconsistent streams; no inference of O's private identity.
No other apps or user data. Clock: elapsedRealtimeNanos at each endpoint.
For each eligible stream sort starts and reports independently. Compare earliest,
complete unanimity or e1<s2, and prefix support against measured first result. Report
coverage, false passes/failures, h, per-session counts. Keep trusted starts; evaluate
intact, every single report deletion and every nonempty proper suffix of reports, not
natural losses. Use a separate forced-edge matching oracle. Invalid starts are not verdicts.

Timing: separate instrumentation, same controls and batch barrier as v3; independent of
the overlap runs. Three sessions; discard only one shuffled 12-cell warmup block in each.
Each of 12 blocks has DD/RD/DR/RR x 2/4/8 and all six arms randomized within cell
(seed 92800 + session). First open completes before the owner sets retry access.
Measure from first submission to final callbacks and any ledger sync; export scorer CSV
and grant checks outside, except the retry transition/check inside. All arms pay for
private scorer timestamps, digest, tasks, barrier. Off, plain batch, batch plus '|0' or '|1',
full logs, volatile long[] starts, private binary file (two 32-bit header fields, w 64-bit
starts, one FileDescriptor.sync per group, file open outside timer). No Log.i for either
ledger. Include allocation, buffering and final commit in timer. Verify ledgers bytewise.
Medians and nearest-rank p95; paired group differences (flag-plain and each minus off)
within device/session/block/schedule/width. No assumption of zero cost or equivalence.
This is an internal prospective plan, not a public preregistration.
