#!/usr/bin/env python3
"""Unified, verbose, multi-core, fault-tolerant APK ad-removal pipeline.

Subcommands:
  check-deps  Verify minimal tooling (python3, java, apktool, signer, optional adb)
  download    Download latest APK by Android package ID (via APKPure)
  decompile   Decompile an APK with apktool using all available CPU cores
  patch       Apply ad-removal patches in parallel across CPU cores
  verify      Run regex verification engine & signature-check detector
  build       Recompile with apktool (-j CPUs), zipalign + sign (v1/v2/v3), verify
  install     Check adb devices and print/run uninstall + install steps
  cleanup     Safely remove an owned apktool decompiled workdir
  run         Execute the full end-to-end pipeline in one command

Exit codes:
  0 = Success / PASS (zero known blocking ad matches remain)
  2 = Tool, dependency, usage, download, decompile, build, or install error
  3 = Possible signature/integrity verification detected (ask user before proceeding)
  4 = Blocking ad findings remain after patching

Uses Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
SKILL_ROOT = SCRIPT_DIR.parent
DEFAULT_PATTERNS = SKILL_ROOT / "reference" / "ad-patterns.json"
CACHE_DIR = Path(
    os.environ.get("APK_AD_REMOVER_CACHE_DIR", str(Path.home() / ".cache" / "apk-ad-remover"))
)
WORKDIR_MARKER = ".apk_ad_remover_workdir"

UBER_SIGNER_VERSION = "1.3.0"
UBER_SIGNER_JAR = CACHE_DIR / f"uber-apk-signer-{UBER_SIGNER_VERSION}.jar"
UBER_SIGNER_URL = (
    f"https://github.com/patrickfav/uber-apk-signer/releases/download/"
    f"v{UBER_SIGNER_VERSION}/uber-apk-signer-{UBER_SIGNER_VERSION}.jar"
)
UBER_SIGNER_SHA256 = "e1299fd6fcf4da527dd53735b56127e8ea922a321128123b9c32d619bba1d835"

PACKAGE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
SAFE_APK_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.apk$")

sys.path.insert(0, str(SCRIPT_DIR))
import patch_ads  # noqa: E402
import verify_ads  # noqa: E402


def default_jobs() -> int:
    return max(1, os.cpu_count() or 4)


def log(stage: str, msg: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{stage}] {msg}", flush=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str], stage: str, check: bool = True) -> subprocess.CompletedProcess:
    log(stage, f"Running: {' '.join(cmd)}")
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.stdout.strip():
        for line in proc.stdout.strip().splitlines()[-25:]:
            print(f"    {line}", flush=True)
    if proc.stderr.strip():
        for line in proc.stderr.strip().splitlines()[-25:]:
            print(f"    [stderr] {line}", flush=True)
    if check and proc.returncode != 0:
        raise RuntimeError(f"Command failed (exit {proc.returncode}): {' '.join(cmd)}")
    return proc


def ensure_uber_signer(auto_download: bool = True) -> Path | None:
    if UBER_SIGNER_JAR.exists():
        digest = sha256_file(UBER_SIGNER_JAR)
        if digest == UBER_SIGNER_SHA256:
            return UBER_SIGNER_JAR
        log("deps", f"Checksum mismatch on {UBER_SIGNER_JAR}, re-downloading...")
        UBER_SIGNER_JAR.unlink(missing_ok=True)

    if not auto_download:
        return None

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    log("deps", f"Downloading uber-apk-signer {UBER_SIGNER_VERSION} -> {UBER_SIGNER_JAR}")
    req = urllib.request.Request(UBER_SIGNER_URL, headers={"User-Agent": "apk-ad-remover/1.1"})
    fd, tmp_name = tempfile.mkstemp(dir=CACHE_DIR, prefix=".uber-apk-signer-", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp, os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(resp, out)
        digest = sha256_file(tmp_path)
        if digest != UBER_SIGNER_SHA256:
            raise RuntimeError(
                f"SHA-256 verification failed for uber-apk-signer: got {digest}, expected {UBER_SIGNER_SHA256}"
            )
        os.replace(tmp_path, UBER_SIGNER_JAR)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    log("deps", f"Verified uber-apk-signer SHA-256: {digest}")
    return UBER_SIGNER_JAR


def validate_safe_workdir(workdir: Path, input_apk: Path | None = None, allow_existing_owned: bool = True) -> Path:
    if workdir.is_symlink():
        raise ValueError(f"Refusing to use symlink as workdir: {workdir}")
    resolved = workdir.resolve()
    forbidden = {Path("/"), Path.home().resolve(), Path.cwd().resolve(), SKILL_ROOT.resolve()}
    if resolved in forbidden:
        raise ValueError(f"Refusing to use protected directory as workdir: {resolved}")
    if input_apk is not None:
        apk_resolved = input_apk.resolve()
        if resolved == apk_resolved.parent or resolved in apk_resolved.parents:
            raise ValueError(f"Refusing workdir that contains the input APK: {resolved}")
    if resolved.exists():
        if not resolved.is_dir():
            raise ValueError(f"Workdir exists and is not a directory: {resolved}")
        has_contents = any(resolved.iterdir())
        if has_contents:
            if not (allow_existing_owned and (resolved / "apktool.yml").is_file() and (resolved / WORKDIR_MARKER).is_file()):
                raise ValueError(
                    f"Refusing to overwrite non-empty directory that is not an owned apk-ad-remover workdir: {resolved}"
                )
    return resolved


def cmd_check_deps(auto_download_signer: bool = True) -> int:
    log("deps", f"Checking minimal dependencies (CPUs detected: {default_jobs()})...")
    missing: list[str] = []

    log("deps", f"OK python3: {sys.executable} ({sys.version.split()[0]})")

    java_path = shutil.which("java")
    apktool_path = shutil.which("apktool")
    adb_path = shutil.which("adb")
    apksigner_path = shutil.which("apksigner")
    zipalign_path = shutil.which("zipalign")
    keytool_path = shutil.which("keytool")

    if java_path:
        log("deps", f"OK java: {java_path}")
    else:
        log("deps", "MISSING java (macOS: brew install openjdk@21 | Linux: sudo apt install openjdk-21-jre-headless)")
        missing.append("java")

    if apktool_path:
        proc = subprocess.run([apktool_path, "--version"], capture_output=True, text=True)
        ver = (proc.stdout.strip() or proc.stderr.strip()).splitlines()[0] if (proc.stdout or proc.stderr) else "unknown"
        log("deps", f"OK apktool: {apktool_path} (v{ver})")
    else:
        log("deps", "MISSING apktool (macOS: brew install apktool | Linux: install apktool 2.8+)")
        missing.append("apktool")

    signer_ok = False
    if java_path:
        try:
            jar = ensure_uber_signer(auto_download=auto_download_signer)
            if jar:
                log("deps", f"OK uber-apk-signer: {jar} (bundled zipalign + v1/v2/v3 apksigner)")
                signer_ok = True
        except Exception as exc:
            log("deps", f"WARN uber-apk-signer unavailable: {exc}")

    if not signer_ok and apksigner_path and zipalign_path and keytool_path:
        log("deps", f"OK fallback signer: {apksigner_path}, {zipalign_path}, {keytool_path}")
        signer_ok = True

    if not signer_ok:
        log("deps", "MISSING APK signer (need uber-apk-signer.jar or apksigner + zipalign + keytool)")
        missing.append("signer")

    if adb_path:
        log("deps", f"OK adb (optional): {adb_path}")
    else:
        log("deps", "INFO adb not installed (optional; macOS: brew install android-platform-tools | Linux: sudo apt install adb)")

    if missing:
        log("deps", f"FAIL: Missing required tools: {', '.join(missing)}")
        return 2
    log("deps", "PASS: All required dependencies are ready.")
    return 0


def cmd_download(package_id: str, output_dir: Path, force: bool = False) -> Path:
    if not PACKAGE_ID_RE.match(package_id):
        raise ValueError(f"Invalid Android package ID: {package_id!r}")

    out_dir = output_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    url = f"https://d.apkpure.net/b/APK/{package_id}?version=latest"
    log("download", f"Fetching latest APK for {package_id} from {url}")
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": (
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
            )
        },
    )

    fd, tmp_name = tempfile.mkstemp(dir=out_dir, prefix=f".{package_id}_", suffix=".tmp")
    tmp_path = Path(tmp_name)
    chosen_name = f"{package_id}_latest.apk"
    try:
        with urllib.request.urlopen(req, timeout=120) as resp, os.fdopen(fd, "wb") as out:
            cd = resp.headers.get("Content-Disposition", "")
            if "filename=" in cd:
                raw_name = cd.split("filename=", 1)[1].split(";", 1)[0].strip().strip('"').strip("'")
                base = Path(urllib.parse.unquote(raw_name)).name
                cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)
                if SAFE_APK_NAME_RE.match(cleaned):
                    chosen_name = cleaned
            shutil.copyfileobj(resp, out)

        with zipfile.ZipFile(tmp_path, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise RuntimeError(f"Corrupt ZIP entry in downloaded APK: {bad}")
            if "AndroidManifest.xml" not in zf.namelist():
                raise RuntimeError(
                    "Downloaded file is not a standalone APK (missing AndroidManifest.xml; "
                    "it may be an XAPK/split bundle). Obtain a standalone APK manually."
                )

        out_path = (out_dir / chosen_name).resolve()
        if out_path.parent != out_dir:
            raise ValueError(f"Unsafe output path escaped output_dir: {out_path}")
        if out_path.exists() and not force:
            raise FileExistsError(f"Destination already exists (pass --force to overwrite): {out_path}")
        os.replace(tmp_path, out_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise

    size_mb = out_path.stat().st_size / (1024 * 1024)
    log("download", f"Saved {out_path} ({size_mb:.2f} MB, SHA-256: {sha256_file(out_path)})")
    return out_path


def cmd_decompile(apk_path: Path, workdir: Path, jobs: int) -> Path:
    if not apk_path.is_file():
        raise FileNotFoundError(f"APK not found: {apk_path}")
    safe_dir = validate_safe_workdir(workdir, input_apk=apk_path, allow_existing_owned=True)
    if safe_dir.exists():
        log("decompile", f"Cleaning existing owned workdir: {safe_dir}")
        shutil.rmtree(safe_dir)
    safe_dir.parent.mkdir(parents=True, exist_ok=True)
    run_cmd(
        ["apktool", "d", "-j", str(jobs), str(apk_path), "-o", str(safe_dir)],
        stage="decompile",
    )
    (safe_dir / WORKDIR_MARKER).write_text("apk-ad-remover\n", encoding="utf-8")
    log("decompile", f"Decompiled to {safe_dir} using {jobs} CPU threads")
    return safe_dir


def cmd_build(workdir: Path, output_apk: Path, jobs: int, input_apk: Path | None = None) -> Path:
    verify_ads.validate_apk_dir(workdir)
    out_resolved = output_apk.resolve()
    if input_apk is not None and out_resolved == input_apk.resolve():
        raise ValueError("Refusing to overwrite input APK in-place; choose a different --output path.")
    out_resolved.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="apk_build_") as tmp_str:
        tmp_dir = Path(tmp_str)
        unsigned_apk = tmp_dir / "unsigned.apk"

        try:
            run_cmd(
                ["apktool", "b", "-j", str(jobs), str(workdir), "-o", str(unsigned_apk)],
                stage="build",
            )
        except RuntimeError:
            log("build", "Standard apktool build failed; retrying with --no-crunch...")
            run_cmd(
                ["apktool", "b", "-j", str(jobs), "--no-crunch", str(workdir), "-o", str(unsigned_apk)],
                stage="build",
            )

        signer_jar: Path | None = None
        try:
            signer_jar = ensure_uber_signer(auto_download=True)
        except Exception as exc:
            log("sign", f"uber-apk-signer unavailable ({exc}); checking system apksigner fallback...")

        signed_out_dir = tmp_dir / "signed"
        signed_out_dir.mkdir(parents=True, exist_ok=True)

        if signer_jar:
            run_cmd(
                [
                    "java",
                    "-jar",
                    str(signer_jar),
                    "-a",
                    str(unsigned_apk),
                    "-o",
                    str(signed_out_dir),
                ],
                stage="sign",
            )
            candidates = sorted(signed_out_dir.glob("*aligned*Signed.apk")) or sorted(
                signed_out_dir.glob("*.apk")
            )
            if not candidates:
                raise RuntimeError("uber-apk-signer produced no signed APK")
            signed_apk = candidates[0]

            run_cmd(
                ["java", "-jar", str(signer_jar), "--onlyVerify", "-a", str(signed_apk)],
                stage="verify-sign",
            )
        else:
            zipalign = shutil.which("zipalign")
            apksigner = shutil.which("apksigner")
            keytool = shutil.which("keytool")
            if not (zipalign and apksigner and keytool):
                raise RuntimeError("No APK signer available (need uber-apk-signer.jar or zipalign + apksigner + keytool).")
            aligned_apk = tmp_dir / "aligned.apk"
            run_cmd([zipalign, "-f", "-v", "4", str(unsigned_apk), str(aligned_apk)], stage="align")
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            keystore = CACHE_DIR / "debug.keystore"
            if not keystore.exists():
                run_cmd(
                    [
                        keytool,
                        "-genkeypair",
                        "-v",
                        "-keystore",
                        str(keystore),
                        "-storepass",
                        "android",
                        "-alias",
                        "androiddebugkey",
                        "-keypass",
                        "android",
                        "-keyalg",
                        "RSA",
                        "-keysize",
                        "2048",
                        "-validity",
                        "10000",
                        "-dname",
                        "CN=Android Debug,O=Android,C=US",
                    ],
                    stage="keystore",
                )
            signed_apk = signed_out_dir / "signed.apk"
            run_cmd(
                [
                    apksigner,
                    "sign",
                    "--v1-signing-enabled",
                    "true",
                    "--v2-signing-enabled",
                    "true",
                    "--v3-signing-enabled",
                    "true",
                    "--ks",
                    str(keystore),
                    "--ks-pass",
                    "pass:android",
                    "--out",
                    str(signed_apk),
                    str(aligned_apk),
                ],
                stage="sign",
            )
            run_cmd([apksigner, "verify", "--verbose", str(signed_apk)], stage="verify-sign")

        with zipfile.ZipFile(signed_apk, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise RuntimeError(f"ZIP integrity check failed on entry: {bad}")

        shutil.copy2(signed_apk, out_resolved)

    size_mb = out_resolved.stat().st_size / (1024 * 1024)
    digest = sha256_file(out_resolved)
    log("build", f"SUCCESS: Final signed APK -> {out_resolved} ({size_mb:.2f} MB)")
    log("build", f"SHA-256: {digest}")
    return out_resolved


def cmd_install(
    signed_apk: Path,
    package_id: str | None = None,
    auto_install: bool = False,
    serial: str | None = None,
) -> int:
    if not signed_apk.is_file():
        raise FileNotFoundError(f"Signed APK not found: {signed_apk}")

    log("install", "IMPORTANT: Because this APK is re-signed with a new certificate,")
    log("install", "you MUST uninstall the original/older app from your Android device first")
    log("install", "(note: uninstalling removes that app's local data).")

    adb = shutil.which("adb")
    if not adb:
        log("install", "adb is not installed. Copy this APK to your phone and install it manually:")
        log("install", f"  {signed_apk}")
        return 2 if auto_install else 0

    proc = subprocess.run([adb, "devices"], capture_output=True, text=True)
    devices = [
        line.split()[0]
        for line in proc.stdout.splitlines()[1:]
        if line.strip() and "\tdevice" in line
    ]
    if not devices:
        log("install", "No Android device connected via adb. Copy this APK to your phone to install:")
        log("install", f"  {signed_apk}")
        if package_id:
            log("install", f'Or connect USB debugging and run: adb uninstall "{package_id}" && adb install "{signed_apk}"')
        return 2 if auto_install else 0

    log("install", f"Connected adb device(s): {', '.join(devices)}")
    if not auto_install:
        if package_id:
            log("install", f'To install via adb, run: adb uninstall "{package_id}" && adb install "{signed_apk}"')
        else:
            log("install", f'To install via adb, uninstall the old app first, then run: adb install "{signed_apk}"')
        return 0

    target_serial = serial
    if len(devices) > 1 and not target_serial:
        raise RuntimeError(
            f"Multiple adb devices connected ({', '.join(devices)}). Re-run with --serial <device_id>."
        )
    if not target_serial:
        target_serial = devices[0]

    adb_base = [adb, "-s", target_serial]
    if package_id:
        log("install", f"Uninstalling existing package {package_id} on {target_serial} (if installed)...")
        uproc = subprocess.run(adb_base + ["uninstall", package_id], capture_output=True, text=True)
        combined = (uproc.stdout + "\n" + uproc.stderr).strip()
        if uproc.returncode != 0 and "DELETE_FAILED_INTERNAL_ERROR" not in combined and "Unknown package" not in combined:
            raise RuntimeError(f"adb uninstall failed: {combined}")

    run_cmd(adb_base + ["install", str(signed_apk)], stage="install")
    log("install", f"Installed successfully on {target_serial}.")
    return 0


def cmd_cleanup(workdir: Path) -> int:
    if workdir.is_symlink():
        raise ValueError(f"Refusing to delete symlink: {workdir}")
    resolved = workdir.resolve()
    forbidden = {Path("/"), Path.home().resolve(), Path.cwd().resolve(), SKILL_ROOT.resolve()}
    if resolved in forbidden:
        raise ValueError(f"Refusing to delete protected path: {resolved}")
    if not resolved.exists():
        log("cleanup", f"Already clean (not found): {resolved}")
        return 0
    if not ((resolved / "apktool.yml").is_file() and (resolved / WORKDIR_MARKER).is_file()):
        raise ValueError(
            f"Refusing to delete {resolved}: missing apktool.yml or {WORKDIR_MARKER}"
        )
    shutil.rmtree(resolved)
    log("cleanup", f"Removed workdir: {resolved}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    jobs = max(1, args.jobs or default_jobs())
    if cmd_check_deps(auto_download_signer=True) != 0:
        return 2

    apk_path = Path(args.apk).resolve()
    if args.workdir:
        workdir = Path(args.workdir)
    else:
        workdir = Path(tempfile.mkdtemp(prefix=f"apk_ad_remover_{apk_path.stem}_"))

    if args.output:
        output_apk = Path(args.output).resolve()
    else:
        output_apk = apk_path.with_name(f"{apk_path.stem}_no-ads-signed.apk")

    patterns = patch_ads.load_patterns(args.patterns)

    safe_workdir = cmd_decompile(apk_path, workdir, jobs=jobs)

    log("verify:before", f"Running baseline ad & signature-check scan ({jobs} workers)...")
    before = verify_ads.verify_apk_dir(
        safe_workdir,
        patterns,
        strict_app_calls=False,
        extra_urls=args.extra_url,
        extra_stubs=args.stub_method,
        extra_components=args.disable_component,
        jobs=jobs,
    )
    log(
        "verify:before",
        f"Baseline blocking findings: {before['blocking_findings']} | counts: {json.dumps(before['counts'])}",
    )

    if before["signature_verification_detected"] and not args.proceed_on_sig_check:
        sig_hits = before["findings"]["signature_checks"]
        log("sig-check", f"WARNING: Detected {len(sig_hits)} possible signature/integrity check(s):")
        for hit in sig_hits[:10]:
            log("sig-check", f"  - {hit['file']}:{hit['line']} -> {hit['detail']}")
        log(
            "sig-check",
            "Re-signing this APK with a new certificate may cause the app to fail or refuse to run.",
        )
        log(
            "sig-check",
            "Ask the user whether they still want to proceed. If confirmed, re-run with --proceed-on-sig-check.",
        )
        return 3

    for pass_num in range(1, args.max_passes + 1):
        log("patch", f"Applying ad-removal pass {pass_num}/{args.max_passes} ({jobs} workers)...")
        p_stats = patch_ads.patch_apk_dir(
            safe_workdir,
            patterns,
            dry_run=False,
            verbose=args.verbose,
            extra_urls=args.extra_url,
            extra_stubs=args.stub_method,
            extra_components=args.disable_component,
            jobs=jobs,
        )
        log("patch", f"Pass {pass_num} summary: {json.dumps(p_stats)}")

        log("verify:after", f"Running verification engine after pass {pass_num}...")
        after = verify_ads.verify_apk_dir(
            safe_workdir,
            patterns,
            strict_app_calls=False,
            extra_urls=args.extra_url,
            extra_stubs=args.stub_method,
            extra_components=args.disable_component,
            jobs=jobs,
        )
        verify_ads.print_report(after, strict_app_calls=False, max_items=15)
        if after["blocking_findings"] == 0:
            log("verify:after", "PASS: Zero known blocking ad matches remain!")
            break
    else:
        log("verify:after", "FAIL: Blocking ad findings still remain after max passes.")
        log(
            "verify:after",
            "Inspect the [BLOCKING] file:line entries above, patch manually or with overrides, and re-run verify.",
        )
        return 4

    final_apk = cmd_build(safe_workdir, output_apk, jobs=jobs, input_apk=apk_path)
    install_rc = cmd_install(
        final_apk,
        package_id=before.get("app_package"),
        auto_install=args.auto_install,
        serial=args.serial,
    )
    if args.cleanup:
        cmd_cleanup(safe_workdir)
    else:
        log("cleanup", f'Workdir kept at {safe_workdir}. Run `cleanup "{safe_workdir}"` to remove it.')
    return install_rc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Unified multi-core APK ad-removal orchestrator."
    )
    sub = p.add_subparsers(dest="command", required=True)

    sp_deps = sub.add_parser("check-deps", help="Check minimal dependencies and fetch uber-apk-signer")
    sp_deps.add_argument("--no-download", action="store_true", help="Do not auto-download uber-apk-signer")

    sp_dl = sub.add_parser("download", help="Download latest APK by package ID")
    sp_dl.add_argument("package_id", help="Android package ID (e.g. com.mobond.mindicator)")
    sp_dl.add_argument("--output-dir", type=Path, default=Path("."), help="Output directory")
    sp_dl.add_argument("--force", action="store_true", help="Overwrite if file already exists")

    sp_dec = sub.add_parser("decompile", help="Decompile APK with apktool")
    sp_dec.add_argument("apk", type=Path, help="Input APK path")
    sp_dec.add_argument("--workdir", type=Path, required=True, help="New or owned output work directory")
    sp_dec.add_argument("-j", "--jobs", type=int, default=None, help="CPU threads (default: all CPUs)")

    sp_patch = sub.add_parser("patch", help="Patch ads out of a decompiled APK directory")
    sp_patch.add_argument("workdir", type=Path, help="Decompiled APK directory")
    sp_patch.add_argument("--patterns", type=Path, default=DEFAULT_PATTERNS)
    sp_patch.add_argument("--extra-url", action="append", default=[])
    sp_patch.add_argument("--stub-method", action="append", default=[])
    sp_patch.add_argument("--disable-component", action="append", default=[])
    sp_patch.add_argument("-j", "--jobs", type=int, default=None)
    sp_patch.add_argument("--dry-run", action="store_true")
    sp_patch.add_argument("--verbose", action="store_true")

    sp_ver = sub.add_parser("verify", help="Verify ad removal and detect possible signature checks")
    sp_ver.add_argument("workdir", type=Path, help="Decompiled APK directory")
    sp_ver.add_argument("--patterns", type=Path, default=DEFAULT_PATTERNS)
    sp_ver.add_argument("--extra-url", action="append", default=[])
    sp_ver.add_argument("--stub-method", action="append", default=[])
    sp_ver.add_argument("--disable-component", action="append", default=[])
    sp_ver.add_argument("-j", "--jobs", type=int, default=None)
    sp_ver.add_argument("--strict-app-calls", action="store_true")
    sp_ver.add_argument("--max-items", type=int, default=20)
    sp_ver.add_argument("--json", action="store_true")

    sp_bld = sub.add_parser("build", help="Recompile, zipalign, sign, and verify APK")
    sp_bld.add_argument("workdir", type=Path, help="Decompiled APK directory")
    sp_bld.add_argument("--output", type=Path, required=True, help="Output signed APK path")
    sp_bld.add_argument("-j", "--jobs", type=int, default=None)

    sp_ins = sub.add_parser("install", help="Check adb and print/run installation steps")
    sp_ins.add_argument("apk", type=Path, help="Signed APK path")
    sp_ins.add_argument("--package", dest="package_id", default=None)
    sp_ins.add_argument("--serial", default=None, help="adb device serial when multiple devices are connected")
    sp_ins.add_argument("--auto-install", action="store_true")

    sp_cln = sub.add_parser("cleanup", help="Remove an owned apktool decompiled workdir")
    sp_cln.add_argument("workdir", type=Path, help="Owned decompiled APK directory")

    sp_run = sub.add_parser("run", help="Run full pipeline end-to-end")
    sp_run.add_argument("apk", type=Path, help="Input APK path")
    sp_run.add_argument("--output", type=Path, default=None, help="Output signed APK path")
    sp_run.add_argument("--workdir", type=Path, default=None, help="New or owned working directory")
    sp_run.add_argument("--patterns", type=Path, default=DEFAULT_PATTERNS)
    sp_run.add_argument("-j", "--jobs", type=int, default=None, help="CPU threads (default: all CPUs)")
    sp_run.add_argument("--max-passes", type=int, default=2)
    sp_run.add_argument("--extra-url", action="append", default=[])
    sp_run.add_argument("--stub-method", action="append", default=[])
    sp_run.add_argument("--disable-component", action="append", default=[])
    sp_run.add_argument("--proceed-on-sig-check", action="store_true", help="Continue even if possible signature checks are detected")
    sp_run.add_argument("--auto-install", action="store_true")
    sp_run.add_argument("--serial", default=None, help="adb device serial for --auto-install")
    sp_run.add_argument("--cleanup", action="store_true", help="Delete temporary workdir after building")
    sp_run.add_argument("--verbose", action="store_true")

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        if args.command == "check-deps":
            return cmd_check_deps(auto_download_signer=not args.no_download)
        if args.command == "download":
            cmd_download(args.package_id, args.output_dir, force=args.force)
            return 0
        if args.command == "decompile":
            cmd_decompile(args.apk, args.workdir, jobs=max(1, args.jobs or default_jobs()))
            return 0
        if args.command == "patch":
            verify_ads.validate_apk_dir(args.workdir)
            patterns = patch_ads.load_patterns(args.patterns)
            res = patch_ads.patch_apk_dir(
                args.workdir,
                patterns,
                dry_run=args.dry_run,
                verbose=args.verbose,
                extra_urls=args.extra_url,
                extra_stubs=args.stub_method,
                extra_components=args.disable_component,
                jobs=args.jobs,
            )
            print(json.dumps(res, indent=2))
            return 0
        if args.command == "verify":
            patterns = verify_ads.load_patterns(args.patterns)
            rep = verify_ads.verify_apk_dir(
                args.workdir,
                patterns,
                strict_app_calls=args.strict_app_calls,
                extra_urls=args.extra_url,
                extra_stubs=args.stub_method,
                extra_components=args.disable_component,
                jobs=args.jobs,
            )
            if args.json:
                print(json.dumps(rep, indent=2))
            else:
                verify_ads.print_report(rep, strict_app_calls=args.strict_app_calls, max_items=args.max_items)
            return 0 if rep["blocking_findings"] == 0 else 4
        if args.command == "build":
            cmd_build(args.workdir, args.output, jobs=max(1, args.jobs or default_jobs()))
            return 0
        if args.command == "install":
            return cmd_install(
                args.apk,
                package_id=args.package_id,
                auto_install=args.auto_install,
                serial=args.serial,
            )
        if args.command == "cleanup":
            return cmd_cleanup(args.workdir)
        if args.command == "run":
            return cmd_run(args)
    except Exception as exc:
        log("error", str(exc))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
