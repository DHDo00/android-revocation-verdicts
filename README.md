# Android Revocation Verdicts

Can a test tell whether the first request was denied when reports arrive out of order or some reports are missing? This repository contains the analysis code, Android test sources and de-identified measurements for controlled URI permission experiments on two Pixel phones and Cuttlefish.

[Browse the results](results/) · [Data guide](DATA.md) · [Replay the logging components](oss/README.md) · [Licenses](#licenses)

## Run the offline analysis

Use Python 3.10 or later with SQLite window functions. Run from the repository root with assertions enabled. The default replay needs only the Python standard library and a writable checkout. It runs offline without Android devices, the SDK or ADB.

~~~sh
sha256sum --check --quiet SHA256SUMS
python3 -B rep/replay.py
python3 -B rep/check_revision.py
~~~

The replay checks all 42 numerical output files, then prints `Native replay complete.` The independent check verifies the observer cases and 46 differing predictions among 1,296 batches. The reference environment used Linux and CPython 3.12.3. The first command uses GNU Coreutils and verifies the release files before any local edits.

Recomputed tables go under `rep/`. The [reference outputs](results/) use the same relative paths, so you can compare files directly.

~~~sh
diff -u results/data/sql_summary.csv rep/data/sql_summary.csv
~~~

## Try one group

The two commands select the same two requests. The trusted width is the last argument. Each invocation reads starts and one report stream.

~~~sh
python3 -B rep/paired/audit.py rep/paired/evidence/phone/logcat1.txt E 11 2
python3 -B rep/paired/audit.py rep/paired/evidence/phone/logcat1.txt B 11 2
~~~

The worker stream (`E`) certifies a read (`R`). In the batch stream (`B`), either outcome could belong to the first request. The tool returns `unknown` with a possible assignment for each outcome.

## Explore the code and data

| Question | Implementation | Results |
| --- | --- | --- |
| Which outcomes fit the observed timestamps? | [Prefix scan and matching](rep/onsite/certify.py) | [Paired summaries](results/paired/results/summary.csv) |
| What happens after one return disappears? | [Synchronous replay](rep/cross/replay.py) | [Deletion trials](results/cross/results/sync_deletions.csv) |
| What does a query select after log loss? | [SQL query](rep/first_survivor.sql) and [suffix analysis](rep/tail_audit.py) | [SQL counts](results/data/sql_summary.csv) |
| How do callbacks and recording costs vary? | [Two-wave and timing analysis](rep/onsite/analyze.py) | [Pixel 8](results/onsite/results/p8/) and [Pixel 11](results/onsite/results/p11/) |
| How do real log tools handle the same records? | [Tradefed](rep/tradefed/), [Appium and LogcatInspector](oss/) | [Batch order](rep/tradefed/order_counts.json) and [page splits](oss/split.csv) |

The loss and reordering analyses operate on controlled test records. They do not estimate failure rates in production. A read can be intentional under a test schedule. It does not demonstrate a platform permission bypass.

## Optional plots and lab sources

For the five data plots, install the package versions in [requirements.txt](rep/requirements.txt) in a compatible virtual environment and make the Liberation Sans font available.

~~~sh
python3 -m pip install -r rep/requirements.txt
python3 -B rep/replay.py --plots
~~~

The plots are written to `rep/src/figures/`. Font, Matplotlib and rendering-library versions may change PDF checksums. Use the default replay for numerical verification.

Android sources and build recipes are in [pixel](rep/pixel/), [paired/testlab](rep/paired/testlab/) and [onsite](rep/onsite/). The build scripts expect platform 35, Build Tools 35.0.1, JDK tools, zip, an absolute path to a new output directory and an exported `LAB_KEYSTORE_PASS` for a temporary signing key. Keep that directory outside the repository. Device collection is separate from replay. The onsite collection scripts install and remove test packages and are intended only for dedicated lab devices. Keep any new captures private until de-identified.

## Licenses

* Original code, build files and documentation are licensed under [Apache-2.0](LICENSE).
* The experimental datasets and result files are licensed under [CC BY 4.0](LICENSE-DATA). See [scope and attribution](DATA.md#attribution).
* External tools and dependencies retain their own licenses. Their source trees, binaries and installed dependencies are excluded.
