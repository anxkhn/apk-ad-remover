---
name: apk-ad-remover
description: Use when the user invokes /apk-ad-remover or asks to remove ads from an Android APK, strip ads from an app, build an ad-free APK, or download an Android APK by package ID and patch out its ads.
---

# APK Ad Remover

Script-driven workflow for removing ads from user-owned Android APKs on personal devices. The Python 3 stdlib scripts (`scripts/apk_ad_remover.py`, `scripts/patch_ads.py`, `scripts/verify_ads.py`) handle decompilation, patching, regex verification, signature-check detection, recompilation, zipalign, v1/v2/v3 signing, and cleanup automatically.

In every command below, replace `<SKILL_DIR>` with the `Base directory for this skill:` path appended to this skill (by default `~/.config/opencode/skills/apk-ad-remover`).

## Checklist

Run steps 1 through 6 in order. Each step explains what it does, the script command to run, and what to do if the script output needs manual follow-up.

### Step 1: Verify minimal tooling

**What this step does:** Confirms that `python3`, `java`, `apktool`, `APKEditor-1.4.9.jar` (for merging split `.xapk`/`.apks`/`.apkm` bundles), and `uber-apk-signer-1.3.0.jar` (for zipalign + v1/v2/v3 signing) are available in `~/.cache/apk-ad-remover/`, and checks whether optional `adb` is installed.

```bash
python3 "<SKILL_DIR>/scripts/apk_ad_remover.py" check-deps
```

- **Exit `0`**: All required tools are ready. Move to Step 2.
- **Exit `2`**: Read which tool is missing and install only that tool:
  - macOS: `brew install openjdk@21` or `brew install apktool`
  - Linux: `sudo apt install openjdk-21-jre-headless` and `apktool` 2.8+
  - Re-run `check-deps` until it exits `0`.

### Step 2: Acquire the APK or split bundle (skip if the user already provided a local file)

**What this step does:** Downloads the latest package for a confirmed Android package ID (for example `com.mobond.mindicator`) from APKPure's `/b/XAPK/` endpoint. That endpoint returns the complete split bundle (`.xapk`) when an app is split and automatically falls back to a standalone `.apk` when the app is not split. It verifies ZIP integrity and saves the file safely inside `<target_dir>`.

```bash
python3 "<SKILL_DIR>/scripts/apk_ad_remover.py" download "<package_id>" --output-dir "<target_dir>"
```

- **Exit `0`**: Note the printed `.xapk` or `.apk` path and move to Step 3.
- **Exit `2`**: If download fails (for example, package not found on APKPure), ask the user to supply a local `.apk`, `.xapk`, `.apks`, `.apkm`, or directory of split `.apk` files.

### Step 3: Merge splits (if needed), decompile, scan, patch, verify, and build

**What this step does:**
1. **Detects format & merges splits automatically**: Inspects the input ZIP central directory (ignoring file extension). If the input is a split bundle (`.xapk`, `.apks`, `.apkm`, or a directory of split `.apk` files), merges all splits (`base` + ABI + DPI + locale + feature DEX) into one standalone `.apk` using `APKEditor-1.4.9.jar` (`-clean-meta -extractNativeLibs true`), cleanly merging binary `resources.arsc` and stripping Play split metadata. (You can also run `merge <input> --output <merged.apk>` standalone.)
2. **Decompiles** the standalone APK with `apktool d` into a fresh temporary working directory.
2. **Baseline scan** (`verify_ads.py`): inventories active ad manifest components, visible ad layout widgets, hardcoded AdMob unit IDs (`ca-app-pub-<16>/<10>`), ad URLs/service intents, unstubbed ad methods, and possible signature/integrity verification checks (`PairIP`, `PackageInfo.signatures`, `SigningInfo`, Play Integrity, SafetyNet).
3. **Patches** (`patch_ads.py`):
   - Disables ad `<activity>`, `<service>`, `<receiver>`, and `<provider>` tags in `AndroidManifest.xml` (`android:enabled="false"`, never touching `MAIN`/`LAUNCHER`), removes `AD_ID` permission, and strips Play Bundle `isSplitRequired` / `requiredSplitTypes` attributes so `aapt2` produces an installable standalone APK.
   - Collapses ad layout widgets (`AdView`, `NativeAdView`, etc.) in `res/layout*/` to `visibility="gone"` and `0.0dip` x `0.0dip`.
   - Zeroes hardcoded AdMob unit IDs in `res/values*/` and `smali*/`.
   - Corrupts ad endpoints and service intents in smali strings (skipping XML `schemas`), inverts AdMob refresh branches, applies scoped ad-SDK offline patches (`const/16`), and stubs ad SDK load/show/initialize methods.
4. **Verifies** (`verify_ads.py`): re-runs all regex checks to confirm `0` known blocking ad matches remain.
5. **Recompiles and signs**: runs `apktool b`, zipaligns and signs with `uber-apk-signer` (`[v1, v2, v3]`), verifies the signature with `--onlyVerify`, and checks ZIP integrity.

```bash
python3 "<SKILL_DIR>/scripts/apk_ad_remover.py" run "<input.apk>" \
  --output "<output_no-ads-signed.apk>" \
  --verbose
```

Branch strictly on the exit code:

- **Exit `0`**: Build and verification succeeded. Proceed to Step 5.
- **Exit `2`**: Tool, decompile, or build error. Read the `[error]` line, fix the reported issue, and do not enter the ad-patching loop.
- **Exit `3`**: Possible signature/integrity verification detected. Stop and ask the user: *"Possible signature/integrity verification was detected in `<files>`, so a re-signed APK may crash or refuse to run. Would you still like to proceed?"* If they confirm, re-run Step 3 with `--proceed-on-sig-check`.
- **Exit `4`**: Blocking ad findings remain after automated patching. Go to Step 4.

### Step 4: Targeted remediation loop (only if Step 3 exited `4`)

**What this step does:** Clears remaining `[BLOCKING]` findings using override flags or targeted smali/XML edits inside the workdir printed by Step 3, then re-verifies and builds. Run at most 3 rounds.

Map each `[BLOCKING]` category to its fix:
- `manifest_ad_components`: pass `--disable-component "<ComponentSubstring>"` (or set `android:enabled="false"` in `AndroidManifest.xml`).
- `smali_ad_urls`: pass `--extra-url "<domain>"` (or edit the `const-string` at the reported `file:line`).
- `smali_ad_methods`: pass `--stub-method "<path/to/Class:methodName>"` (slash path format, `V` or `Z` return type; for other return types, edit the method at `file:line`).
- `layout_ad_views` or `res_ad_unit_ids`: edit the reported XML `file:line` directly.

```bash
python3 "<SKILL_DIR>/scripts/apk_ad_remover.py" patch "<workdir>" \
  --extra-url "<domain>" \
  --stub-method "<path/to/Class:methodName>" \
  --disable-component "<ComponentSubstring>" \
  --verbose

python3 "<SKILL_DIR>/scripts/apk_ad_remover.py" verify "<workdir>" \
  --extra-url "<domain>" \
  --stub-method "<path/to/Class:methodName>" \
  --disable-component "<ComponentSubstring>"
```

Once `verify` exits `0`, compile and sign:

```bash
python3 "<SKILL_DIR>/scripts/apk_ad_remover.py" build "<workdir>" --output "<output_no-ads-signed.apk>"
```

If findings still remain after 3 rounds, stop and report the remaining `file:line` list to the user.

### Step 5: Deliver and install

**What this step does:** Tells the user where the signed APK is and optionally installs it over USB via `adb`.

Always remind the user **to uninstall the original/older app first** (the re-signed APK uses a new certificate, so Android rejects in-place upgrades, and uninstalling removes that app's local data).

- If `adb devices` shows a connected phone and the user explicitly asks to uninstall the old app and install the new APK:

```bash
python3 "<SKILL_DIR>/scripts/apk_ad_remover.py" install "<output_no-ads-signed.apk>" \
  --package "<package_id>" \
  --auto-install
```

  (Add `--serial "<device_id>"` if more than one device is connected.)
- Otherwise, provide the exact path and SHA-256 of `<output_no-ads-signed.apk>` so the user can sideload it manually.

### Step 6: Cleanup

**What this step does:** Safely removes the temporary `apktool` working directory (only after verifying both `apktool.yml` and `.apk_ad_remover_workdir`).

Ask the user if they want to delete the temporary workdir printed in `[cleanup]`, or run:

```bash
python3 "<SKILL_DIR>/scripts/apk_ad_remover.py" cleanup "<workdir>"
```

Done when exit code is `0`.

## Reference files

Consult only when tuning patterns or investigating custom app-specific ad wrappers:

- `reference/lucky-patcher-techniques.md`: technical summary of every patching pass and signature-check rule.
- `reference/ad-patterns.json`: ad SDK signatures, smali prefixes, `[HTTP]`/`[ALL_STRINGS]` domain lists, method stub lists, and ad layout widgets.
