# Private source replay for the 4AA conditional fixture

Run the entry point on unprivileged x86-64 Linux with Python 3.11 or later for the outer command, util-linux `unshare`, Bubblewrap and working unprivileged user, network, PID and mount namespaces. The inner interpreter is the pinned CPython 3.12.14. The output directory must be new. The compile and replay children have an empty home and no network routes.

From this directory, set `PROJECT_DIR` to the directory containing `project-sources.tar.xz` and `project-inputs.json`, and `TOOLS_DIR` to the output of the public tool provisioning command. The latter contains `ubuntu/`, `rust/`, `python/` and `wheels/`. Use these arguments directly or substitute your own paths.

```bash
python3 -B replay.py "$PROJECT_DIR" "$TOOLS_DIR" "$PWD/results"
```

For an independent HMAC check using the reviewer’s own run, supply a new filename in an existing private directory outside the results. The program creates it with mode 0600 and places only this session’s freshly generated 32-byte synthetic key there. A replay without that argument retains only a key fingerprint. Exclude the key from evidence returns.

```bash
python3 -B replay.py --test-key-file "$PRIVATE_DIR/test.key" "$PROJECT_DIR" "$TOOLS_DIR" "$PWD/reviewer-results"
```

## Source and tool inputs

* The source archive has SHA-256 `d793e58c4565f88a8f673c18e5d41ed90e7c700d0ae2b4147f6502c3837e2321`. The per-file manifest has SHA-256 `7b8dcdb29b9790e60e4813b3e304339901a99615c891e232bd003c8541b15c1c`. The entry point checks both pins and all 1,768 file hashes, lengths and modes before compiling. It also checks the identities of the 1,422 vendored Rust files against the retained build manifest.
* The private narrow successor supplies 346 files, including 89 fixture files. The other private source revision supplies the Rust vendor tree. The five original project executables are absent. Their expected sizes and hashes are in the manifest. The public tool files, Debian-package and archive hashes, fixture files, guard and source revisions are listed in `INPUTS.json`.
* Each C++ compilation receives only its named translation unit and its quoted project include where required. The Rust build starts from its four pinned crate inputs, its build script and its vendor directory, with an empty target and Cargo home. All five compilers use the pinned Ubuntu build userland. Separate writable directories and namespaces isolate each compilation.
* The entry point inserts the five fresh project binaries into the private runtime and mounts the assembled project read-only. The original guarded command runs in a newly created virtual environment. Pip installs the three pinned wheels offline. The runner records the actual libraries and the interpreter selected for this invocation.

## Reading the results

`native-builds.json` gives the five built program hashes and their historical references. The rebuilt binaries are under `binaries/`. The compiler commands, source visibility, network namespace references, toolchain identities and output records are under `logs/`. The Rust build manifest and full feature output are in `logs/pe-rfc8032-stream/`.

`case/result.json` records both completions, budget recovery, negative controls and successful native process launches. Read `case/verified-receipts.json` for all 18 individual checks across the two completions. The accepted smoke driver still runs through the parentless successor's original integrity and dependency checks.

`case/signed/` contains the raw configuration, both lists of nine HMAC-authenticated stage receipts, both copies of the budget, signed state at the recorded points, the original paused backup ZIP and the two negative-control envelopes. The altered receipt retains its original MAC. The deliberately inconsistent budget has a genuine MAC from the same session. `case/negative-controls.json` records the production refusals, changed field and independent checks. Receipt envelopes can be authenticated offline with the test key from the corresponding run. Canonical HMAC input is the payload serialised as sorted-key compact ASCII JSON with a final newline, using SHA-256. `EXPECTED.json` gives the fixed logical results and permitted run-dependent fields.

The full stdout, stderr and exit status of the case are in `case/guarded-case.*`. If a command fails, retain the output directory and choose a new one after fixing the cause. Build and runtime workspaces are disposable. Technical results cover the conditional synthetic fixture, with full-stream processing, qualification and admission all false.
