# Logging component replays

These checks reuse the nine paired sessions, covering 1,296 groups and 24,192 tagged events. All commands run on the host. They supply previously recorded output to individual components. No live Android device is involved.

The short offline check is `python3 -B rep/check_revision.py` from the repository root. It verifies the queue digests and compares the two first-report rules. The optional runs below exercise the upstream components. Start each block in the `oss/` directory.

## Tradefed

Set `AOSP_ROOT` to a local Android source checkout with a prebuilt JDK 21 for Linux x86-64. The reference revisions for `tools/tradefederation/core` and `tools/tradefederation/prebuilts` were `5016e401dda81550fe37f761eebdbe200a080d7c` and `0e7e8f36f6f7b391070dc4a3d644ab80d0763436`. The adapter and reference outputs are shared with [the offline analysis](../rep/tradefed/).

~~~sh
tfdir=../rep/tradefed
python3 -B "$tfdir/run_tf.py" ../rep tf "${AOSP_ROOT:?Set AOSP_ROOT}"
cmp "$tfdir/tf-hashes.json" tf/inputs.json
python3 -B "$tfdir/queue_order.py" ../rep order tf
cmp "$tfdir/queue_sha256.json" order/queue_sha256.json
cmp "$tfdir/batch_order.csv" order/batch_order.csv
cmp "$tfdir/order_counts.json" order/order_counts.json
~~~

The parser receives chunks of 1, 500 and 2,688 lines. Each of the 27 exports preserves the order of tagged messages. Choosing the first batch report by file order versus application timestamp changes the predicted label in 46 groups. The selection rules are part of the analysis adapter.

## Appium

Tested with Node.js 24.22.3 and npm 11.19.1. The first command requires a populated dependency cache or registry access. The adapter feeds the log reader a recorded stream through a local child process.

~~~sh
npm ci --ignore-scripts --no-audit --no-fund
node capture.mjs ../rep out
python3 -B score.py ../rep out
python3 -B verify.py ../rep out
~~~

The 18 replays cover both whole-session and 500-event reads. Page boundaries split 36 groups. The [split file](split.csv) records the consequences of inspecting only the later page as well as the results when all starts remain available.

## LogcatInspector

This step uses the same local checkout and `platform_testing` at `8037f13cdf3d529fe396f5013f8f944050229861`. The adapter uses a synthetic UTC date to convert the relative header times.

~~~sh
python3 -B run_inspector.py ../rep inspection "${AOSP_ROOT:?Set AOSP_ROOT}"
cmp inspector-hashes.json inspection/inspector-hashes.json
cmp inspector.csv inspection/inspector.csv
~~~

The assertion tests for the presence of a denial or read after a start. Both queries succeed in the 648 mixed groups. A group containing a denial can still begin with a read.
