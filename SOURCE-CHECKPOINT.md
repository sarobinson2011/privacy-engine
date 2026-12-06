# Privacy Engine G4 source checkpoint

This prerelease packages the C4 source for one synthetic Linux x86-64 conditional replay. The reviewed C4 source revision is `c7ea8dd0735f105a0e7fd87b58b73d8c91e82822` with tree `166540d8313c39599fb1e091b5e659275aa78832`. Its 79 tracked files are included byte for byte. The export adds this note and the three licence files from the [published C4 kit](https://github.com/sarobinson2011/privacy-engine/releases/tag/c4-source-repro-v1).

## Verified scope

The saved C4 verification records document clean source builds matching the pinned digests of all five Linux x86-64 programs. The synthetic replay authenticated all nine stage receipts at first completion and again after restore. All 26 backup members and the signed budget matched across restore. The recorded checks also detected an altered receipt and rejected an inconsistent restored budget.

These findings apply to the documented C4 source, toolchain and single synthetic 4AA case. Each run uses a fresh session key, so the signed budget digest can vary between runs. Runtime coverage is the conditional case. Production qualification and live deployment remain outside this prerelease.

## Reproduce the C4 case

Clone the tag for a clean Git checkout. The [checkout README](README.md) documents the Linux tools, namespace requirements and pinned public inputs. Its earlier rights review is supplemented by the licence documents below. Run from the checkout root with a new result directory.

```sh
python3 -B replay.py ../privacy-engine-result
```

Use `RESULT.json` in that directory to locate the verdict or first failing step. The C4 replay builds the project executables after acquiring the pinned inputs.

## Licences

The [project licence notice](notices/PROJECT-LICENSING.md), [file-level scope](notices/PROJECT-LICENCE-SCOPE.tsv) and [Apache License 2.0 text](notices/Apache-2.0.txt) carry the existing grant. The original MIT adapter, 4P, synthetic fixture and standards notices continue to govern their respective material.
