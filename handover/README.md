# Privacy Engine private source handover

Build all five native programs and run the accepted 4AA conditional fixture from the supplied sources. An engineer with this private ZIP can fetch the 40 public build and runtime inputs from their documented upstream locations. The fixture supplies three Ed25519-signed messages. Each fresh run creates its own disposable local HMAC key.

## Run

Use Linux x86-64 with Python 3.11 or later, Bash, GNU coreutils, tar, gzip, xz, dpkg-deb, GnuPG (gpg), util-linux (unshare) and Bubblewrap (bwrap). The Linux kernel must allow an ordinary user to create user, network, PID and mount namespaces. Allow about 2 GiB of working space plus compiler memory. Start in the directory containing this README after extracting the ZIP into an empty directory. Choose a new work directory outside the extracted handover.

```bash
python3 -B reproduce.py ../pe-private-run
```

The entry point verifies this handover, fetches 255,524,870 bytes of public archive inputs, checks SHA-256 and the recorded Ubuntu signatures, installs the tools locally, builds the five programs offline and exercises the unchanged private runtime guard. The case pauses, backs up, completes, restores and completes again. It also runs both negative controls on disposable state.

For an independent HMAC audit, use the following form. Choose a new filename in an existing private directory. The 32 bytes it receives belong to this synthetic run. The file is created with mode 0600.

```bash
python3 -B reproduce.py --test-key-file ../my-synthetic-session.key ../pe-private-review
```

For a disconnected machine, stage the forty public files beforehand with `python3 -B public/fetch.py ../pe-public-archives` and add `--archives ../pe-public-archives` to the main command. The executable, target, Cargo, wheel-install and session directories start fresh with either form. The Linux host supplies kernel namespace support and basic provisioning tools. The fetcher records the upstream URL that supplied each file. It retries transient failures with backoff. Three historical Ubuntu packages have verified alternate locations in the official Ubuntu snapshots or Launchpad primary archive. Every route must supply the same length and SHA-256 listed in the frozen manifest.

## Inspect a run

| Path in the new work directory | Contents |
| --- | --- |
| `logs/` | Full commands and acquisition, staging and replay logs |
| `result/native-builds.json` | Five fresh executable digests, the historical comparisons and the Rust manifest comparison |
| `result/logs/` | Source visibility, compiler identity, namespace and actual commands for each build |
| `result/case/result.json` | Outcome, both completion counts, restoration, negative controls and native launches |
| `result/case/signed/` | Raw configuration, state, backup, both receipt sets, both live budgets and the modified control envelopes |
| `result/case/verified-receipts.json` | Individual receipt results, fixture checks and configuration bindings |

The two signed budget files in one run must be byte-identical. Fresh sessions use a new key, a new configuration nonce and measured charged time. The session envelopes and their SHA-256 values can therefore differ between engineers. The 530-byte November budget and its digest in the freeze identify the historical reference run.

## Input provenance and access

The narrow revision already contains the pinned Cargo configuration at `payload/kit/kernel/crypto_backend/.cargo/config.toml`, SHA-256 `77e9219c27274120197571fd165cbe4121963b5ad3bc0b20b383c86ef0ce6c2b`. The original freeze grouped that configuration with the omitted vendor tree. Only the 1,422 vendored files need to be added from Candidate 2.

The private source archive contains 346 files selected from private revision `5186a931eefb634eaf7c1a49372f08efda56fb07` and the 1,422 vendored Rust files from Candidate 2 revision `6909bad9a2e5c3eebccd1c8fc1b47af4ad09d6b6`. The first group includes the 89 original fixture files. The five project ELF files are excluded at intake. The selected source archive has SHA-256 `d793e58c4565f88a8f673c18e5d41ed90e7c700d0ae2b4147f6502c3837e2321`. `project/project-inputs.json` records every retained file and the identities of the five programs to build. Project Python runs from the pinned source.

The definition export matches all 92 tracked files of the public tag at `266e796893e9377706ca1567bd9584ad46358ed1`. The runnable implementation, signed fixture and Candidate 2 vendor selection come through this private handover. The external compiler, interpreter, system libraries and three wheels are ordinary pinned inputs. Their filenames, sizes, SHA-256 values and public URLs are in `public/public-inputs.json`. [Public definition](https://github.com/sarobinson2011/privacy-engine/tree/266e796893e9377706ca1567bd9584ad46358ed1)

The Anchor freeze defines the exact fields and allowed variation in `freeze/`. `runner/README.md` describes the lower-level invocation. The independently reviewed publication status and all redistribution decisions remain separate. Use this handover privately.
