# Data guide

The release contains 43,860 request rows. Of these, 720 belong to the pilot. The remaining 43,140 include setup controls and timing warm-ups. Use the denominators for each analysis below. Several reports can describe the same request.

| Capture directory under `rep/` | Request rows | Unit of analysis |
| --- | ---: | --- |
| `pixel/capture`, `cross/p11_sync` | 5,700 | 2,850 attempts per phone. Each phone supplies 180 serial and 180 barrier groups of revoked calls. |
| `paired/evidence/{phone,virtual,p11}` | 6,048 | 432 groups on each of three platforms. Worker, eager and batch reports share a request set. |
| `onsite/study/{p8,p11}/overlap` | 5,184 | 432 two-wave groups per phone. Two attempts start in the first wave. |
| `onsite/study/{p8,p11}/cost` | 26,208 | Six arms. After excluding block 0, each phone has 432 matched sets and 2,016 measured attempts per arm. |
| `onsite/pilot/{p8,p11}` | 720 | Two pilot phases. The replay validates them and excludes them from the main estimates. |

`phone` and `p8` refer to Pixel 8 on Android 16. `virtual` is an Android 16 Cuttlefish engineering image. `p11` is Pixel 11 on Android 17. Hardware, OS and build differences are confounded. Keep results separate by platform and experiment.

## Reading a capture

* Join within a capture, phase, session and cycle. `width` is the planned number of attempts. `ticket` or `id` links a request to the scoring record. A time-only analysis hides this linkage.
* `requests*.csv` stores per-request times and outcomes. `D` means denied and `R` means a verified read of synthetic data. The synchronous files use `java.lang.SecurityException` and `read`. In a schedule such as `RD`, the letters refer to the intended outcomes for the first attempt or wave and subsequent attempts. Synchronous phase codes have their own meaning.
* `checks*.csv` records the controller state, permission checks and counters. `instrument*.txt` contains the test completion summary. `manifest.json` describes the platform and code. `receipts.json` records the session order, test package status and file digests.
* In `logcat*.txt` the tagged payload is `run|cycle|channel|ns|outcome|first_flag`. S marks starts, E worker results, A eager notifications and B batch reports. A dash indicates an unused field. The first flag is available only in selected batch streams. The cost logs use a shorter form when the flag is absent. File order and timestamp order can differ.
* `observers*.csv` records ContentObserver delivery. The AppOps files have headers only because the study observed no callbacks. Empty overlap log files reflect the acquisition protocol.
* `timing*.csv` contains group timing and arm assignments. A zero timestamp in an unused field is a sentinel. The binary ledgers hold only big-endian signed integers. Each record has a 32-bit cycle, a 32-bit width and one 64-bit start time per attempt. The replay reconstructs every ledger from the published rows and compares bytes.
* `paired/evidence/cpu.csv` holds host microbenchmark durations. Subsets, log cuts, SQL trials and component replays reuse existing observations.

## De-identification and integrity

The capture manifests, receipts and log headers were processed for release. The public files omit personal names, contact information, host paths, build fingerprints, boot IDs and counts, device interfaces, and calendar times. Test app UIDs, process and thread IDs use aliases within each capture. Run tags are synthetic labels. They have no authentication role.

Device timestamps in each capture directory containing a manifest have a shared offset removed. The first positive event is placed at 1,000,000,000 ns. Durations, ties, ordering and differences within that capture are preserved. The header clock for each paired log starts at a synthetic January 1, 00:00:01.000 and preserves millisecond differences. Manifest and receipt times are elapsed microseconds from the start of that capture. Do not align independent captures by these clocks.

The 42 reference results in `results/` are derived from the v5.8 measurements. Forty match the original numerical files byte for byte. The other two carry the new thread aliases (`data/intervals.csv`) or relative event times (`paired/results/witnesses.json`). Tradefed batch times, queue digests and supplemental input hashes also refer to the public records.

File checksums cover the public versions. `collection_build_sha256` identifies the historical build recipe. The active source hashes reference the distributed recipes with environment-based signing credentials. APK digests describe the historical builds. `rep/host_commitments.json` preserves digest references to historical launchers and setup documents outside the offline release. These references permit consistency checks only. APKs, signing material, system images, private launchers and unfiltered device logs are excluded.

## Attribution

[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) applies to the capture records, manifests, receipts, measurements, numerical reference results, recorded component outputs and derived experimental data. It includes the files under `results/` and the measurement files in the capture directories above, `rep/tradefed/` and `oss/`. Source files, dependency metadata and documentation are covered separately as described in the [README](README.md#licenses).

When sharing the data, credit **Android Revocation Verdicts contributors**, name the dataset **Android Revocation Verdicts**, link to the repository version used and the [license](https://creativecommons.org/licenses/by/4.0/), and indicate any changes. The [full terms](LICENSE-DATA) govern reuse.
