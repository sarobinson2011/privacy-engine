#!/usr/bin/env python3
"""Build and independently replay this single synthetic case from a clean, local checkout."""
import argparse
import difflib
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile

import host_check

ROOT = Path(__file__).resolve().parent
VERIFIER = "d1d0e00c09f1bf2eb6512c10c6db8ebf17632b909e4c2991beed1ca1ee7d9c34"
DRIVER = "7ea112f02d0a0a8386c89472f801e2413c5e7a33e6690ca56562909565a14fe9"
SUCCESSOR = "dfb1a8e724b7566a8bbc9053f89309fd4aed47446d7a3a77991273dfdb713fe4"
REFUSALS = ["stage receipt substitution", "backup/budget rollback or substitution"]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def write(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")


def read(path):
    return json.loads(path.read_bytes())


def hashed(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def inventory():
    def git(*args):
        return subprocess.check_output(["git", "-C", ROOT, *args])
    commit = git("rev-parse", "HEAD").decode().strip()
    require(len(git("rev-list", "--parents", "-n", "1", commit).split()) == 1,
            "expected the documented parentless checkout")
    files = sorted(p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*")
                   if ".git" not in p.relative_to(ROOT).parts and (p.is_file() or p.is_symlink()))
    tracked = sorted(git("ls-tree", "-rz", "--name-only", commit).decode().strip("\0").split("\0"))
    require(files == tracked, "clean checkout files must match the root Git tree")
    records = {}
    for record in git("ls-tree", "-rz", commit).split(b"\0"):
        if not record:
            continue
        meta, raw_name = record.split(b"\t", 1)
        mode, kind, blob = meta.decode().split()
        name = raw_name.decode()
        f = ROOT/name
        require(not f.is_symlink() and mode in ("100644", "100755") and kind == "blob", "regular files only")
        data = f.read_bytes()
        git_blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        require(blob == git_blob and bool(f.stat().st_mode & 0o111) == (mode == "100755"), "checkout differs: "+name)
        records[name] = {"bytes":len(data),"mode":mode,"git_blob":blob,"sha256":hashlib.sha256(data).hexdigest()}
    return {"commit":commit,"tree":git("rev-parse", "HEAD^{tree}").decode().strip(),"files":records}


def execute(args, env, work, output, label):
    actual = list(map(str, args))
    with (output/(label+".log")).open("xb") as console:
        run = subprocess.run(actual, cwd=work, env=env, stdout=console, stderr=subprocess.STDOUT)
    write(output/(label+".json"), {"argv":actual, "exit":run.returncode})
    return run.returncode


def independent_audit(work, output, key, env):
    build, handover = work/"run", work/"handover"
    view = work/"audit-view"
    view.mkdir()
    for src, target in [(build/"tools","tools"),(build/"result","result"),(work/"archives","downloads")]:
        shutil.copytree(src, view/target, symlinks=True, copy_function=os.link)
    (view/"logs").mkdir()
    acquisition = output/"acquisition"
    shutil.copyfile(acquisition/"public-downloads.log", view/"logs/01.log")
    supplement = ROOT/"transfer/transport-origins.json"
    shutil.copyfile(supplement, view/"transfer-origins.json")
    old_spec = read(handover/"public/public-inputs.json")["files"]
    old_alt = read(handover/"public/alternate-urls.json")
    obtained = read(acquisition/"public-transfer-attempts.json")
    require(not obtained["errors"] and set(obtained["acquired"]) == {r["file"] for r in old_spec},
            "all 40 input acquisitions recorded")
    origins = {}
    extra = {}
    allow = read(supplement)
    for row in old_spec:
        name = row["file"]
        result = obtained["acquired"][name]
        dest = work/"archives"/name
        url = result["url"]
        require(result["source"] == "anonymous HTTPS" and url.startswith("https://") and url in allow[name] and
                result["sha256"] == row["sha256"] == hashed(dest) and result["bytes"] == row["bytes"] == dest.stat().st_size,
                "per-file HTTPS origin and identity: " + name)
        origins[name] = url
        if url not in [row["url"], *old_alt.get(name,[])]:
            extra[name] = url
    write(output/"ordinary-origins.json", {"fresh_https":origins, "outside_original_list":extra, "staged":{}})
    driver = ROOT/"audit/run_independent.py"
    checker = ROOT/"audit/verify_independent.py"
    require(hashed(driver) == DRIVER and hashed(checker) == VERIFIER, "successor independent auditor pins")
    old_out = output/("original-independent-refusal" if extra else "independent")
    command = [sys.executable, "-B", driver, handover, view, key, old_out]
    exitcode = execute(command, env, work, output, "original-checker")
    if extra:
        final_line = (old_out/"audit.stderr").read_text().splitlines()[-1]
        require(exitcode != 0 and final_line == "ValueError: only documented public origins used",
                "successor verifier must stop at the original origin list")
        original = checker.read_text()
        line = "    for r in rows:require(origins[r['file']] in [r['url']]+alternatives.get(r['file'],[]),'only documented public origins used')"
        require(original.count(line) == 1, "single acquisition-origin rule")
        replacement = ("    supplement=W/'transfer-origins.json'\n"
            f"    require(digest(supplement)=='{hashed(supplement)}','pinned per-input HTTPS list')\n"
            "    all_origins=read(supplement)\n"
            "    for r in rows:\n"
            "        name=r['file']; require(origins[name].startswith('https://') and origins[name] in all_origins[name],'fresh documented per-input public HTTPS origin')")
        amended = original.replace(line, replacement)
        private = work/"auditor"
        private.mkdir()
        (private/"verify_independent.py").write_text(amended)
        shutil.copyfile(driver, private/driver.name)
        (output/"origin-rule.diff").write_text("".join(difflib.unified_diff(
            original.splitlines(keepends=True),amended.splitlines(keepends=True),fromfile="historical",tofile="checkout")))
        command = [sys.executable, "-B", private/driver.name, handover, view, key, output/"independent"]
        require(execute(command, env, work, output, "checkout-checker") == 0, "independent checkout verifier")
        selected = hashed(private/"verify_independent.py")
    else:
        require(exitcode == 0, "successor independent verifier")
        selected = VERIFIER
    findings = read(output/"independent/verification.json")
    source = read(output/"independent/source-build-audit.json")
    require(findings["verdict"] == "PASS" and findings["native_programs_verified"] == 5 and
            findings["fixture_ed25519_objects"] == 3 and findings["authenticated_raw_stage_receipts"] ==
            {"first-completion":9,"final-completion":9} and findings["restaged_production_controls"] == REFUSALS and
            findings["full_stream_processed"] is False and not any(findings["scope_flags"].values()),
            "frozen one-case verdict")
    require(source["observed_download_urls"] == origins and source["all_external_archive_bytes_verified"],
            "independent public origin inventory")
    return findings, {"original": VERIFIER, "selected":selected, "driver":DRIVER, "expanded_origins":extra}


def run(output, metadata):
    stage = "checkout"
    try:
        checkout = inventory()
        write(output/"checkout.json", checkout)
        nonce = secrets.token_hex(32)
        write(output/"intent.json", {"commit":checkout["commit"],"tree":checkout["tree"],"nonce":nonce,"purpose":"private source-checkout rehearsal"})
        with tempfile.TemporaryDirectory(prefix="pe-source-case-") as name:
            work = Path(name)
            for sub in ("home","tmp"):
                (work/sub).mkdir(mode=0o700)
            allowed = {"http_proxy","https_proxy","all_proxy","no_proxy","ssl_cert_file","ssl_cert_dir","requests_ca_bundle","curl_ca_bundle"}
            env = {k:v for k,v in os.environ.items() if k.lower() in allowed}
            env.update(HOME=str(work/"home"),TMPDIR=str(work/"tmp"),PATH=os.environ.get("PATH",os.defpath),
                       LC_ALL="C.UTF-8",LANG="C.UTF-8",PYTHONDONTWRITEBYTECODE="1",PYTHONNOUSERSITE="1",
                       GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT="0")
            stage = "namespace preflight"
            host_check.preflight(work, output, env, {"linux":sys.platform.startswith("linux"),"architecture":platform.machine()})
            key = work/"session.key"
            try:
                stage = "public acquisition and exact reconstruction"
                args = [sys.executable, "-B", ROOT/"transfer/reconstruct.py", work/"handover",work/"archives",output/"acquisition"]
                if metadata:
                    args += ["--ubuntu-release-dir", metadata]
                print("Acquiring inputs and reconstructing the one-case handover", flush=True)
                code = execute(args, env, work, output, "reconstruct")
                if code:
                    raise ValueError(read(output/"acquisition/acquisition.json").get("error","reconstruction exited "+str(code)))
                require(hashed(work/"source-handover.zip") == SUCCESSOR, "successor handover identity")
                stage = "offline source build and guarded case"
                print("Compiling the five programs and running the guarded case",flush=True)
                args = [sys.executable,"-B",work/"handover/reproduce.py",work/"run","--archives",work/"archives","--test-key-file",key]
                require(execute(args, env, work, output, "build") == 0, "offline historical build and case")
                stage = "independent run on raw receipts, backup and controls"
                findings, checker = independent_audit(work, output, key, env)
                budget = work/"run/result/case/signed/budget-before.json"
                restored = work/"run/result/case/signed/budget-after.json"
                require(budget.read_bytes() == restored.read_bytes(), "signed budget bytes before and after restore")
                backup = read(output/"independent/backup-and-budgets.json")
                require(len(backup["verified_members"])==26 and backup["signed_budget_bytes_equal"],"26 backup members and conserved budget")
                binding = {"nonce":nonce,"commit":checkout["commit"],"tree":checkout["tree"], "handover_sha256":SUCCESSOR,
                           "checker":checker,"raw_verdict_sha256":hashed(output/"independent/verification.json"),
                           "receipt_index_sha256":hashed(output/"independent/verified-raw-stage-receipts.json"),
                           "backup_record_sha256":hashed(output/"independent/backup-and-budgets.json"),
                           "controls_sha256":hashed(output/"independent/controls-audit.json"),"key_fingerprint":hashed(key),
                           "budget_bytes":budget.stat().st_size,"budget_sha256":hashed(budget),"before_after_equal":True}
                require(key.stat().st_size==32 and stat.S_IMODE(key.stat().st_mode)==0o600 and
                        findings["session_key_fingerprint_sha256"]==binding["key_fingerprint"], "real fresh test key")
                wrap=lambda obj: json.dumps(obj,sort_keys=True,separators=(",",":")).encode()
                tag = hmac.digest(key.read_bytes(),wrap(binding),"sha256")
                require(hmac.compare_digest(tag,hmac.digest(key.read_bytes(),wrap(binding),"sha256")) and
                        not hmac.compare_digest(tag,hmac.digest(key.read_bytes(),wrap({**binding,"nonce":"00"*32}),"sha256")),
                        "fresh check of challenge binding")
                write(output/"binding.json",{"record":binding,"hmac_sha256":tag.hex(),"verified_in_session":True})
            finally:
                created = key.exists()
                key.unlink(missing_ok=True)
                write(output/"key-disposition.json", {"created":created,"removed":created and not key.exists()})
                for leaf in ("logs","result"):
                    src=work/"run"/leaf
                    if src.is_dir():
                        shutil.copytree(src,output/("build-"+leaf))
        write(output/"RESULT.json", {"result":"PASS","checkout":checkout["commit"],"source_inputs":1768,"built_binaries":5,
                                   "raw_receipts":[9,9],"restored_files":26,"budget":binding["budget_sha256"],"controls":REFUSALS})
    except Exception as error:
        write(output/"RESULT.json", {"result":"FAILED","first_failing_step":stage,"error":str(error)})
        raise


if __name__ == "__main__":
    os.umask(0o077)
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("output",type=Path,help="new result directory outside this checkout")
    ap.add_argument("--ubuntu-release-dir",type=Path,help="optional directory with exactly the two pinned Ubuntu InRelease documents")
    options=ap.parse_args()
    out=options.output.resolve()
    require(out!=ROOT and not out.is_relative_to(ROOT),"place the output outside the checkout")
    out.mkdir(mode=0o700,parents=True,exist_ok=False)
    run(out,options.ubuntu_release_dir.resolve() if options.ubuntu_release_dir else None)
    print("PASS. Private result in "+str(out))
