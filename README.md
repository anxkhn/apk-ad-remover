# apk-ad-remover

[![skills.sh](https://img.shields.io/badge/skills.sh-apk--ad--remover-000000?style=flat)](https://skills.sh/anxkhn/apk-ad-remover)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

An Agent Skill for **OpenCode**, **Claude Code**, **Cursor**, **Codex**, and other `skills.sh`-compatible coding agents that strips ads from user-owned Android APKs (and split bundles `.xapk`, `.apks`, `.apkm`) using minimal dependencies (`apktool`, Java, `APKEditor`, `uber-apk-signer`, and pure Python 3 stdlib scripts).

> [!NOTE]
> All heavy lifting runs inside deterministic Python 3 standard-library scripts (`scripts/apk_ad_remover.py`, `scripts/patch_ads.py`, `scripts/verify_ads.py`), so even small, fast models can execute the full pipeline reliably without guessing.

---

## Install

### Single-prompt install (paste into your AI coding agent)

```text
Install the apk-ad-remover skill globally from https://github.com/anxkhn/apk-ad-remover using `npx skills add anxkhn/apk-ad-remover -g -y`, then run `check-deps` to verify Java, apktool, APKEditor, and uber-apk-signer are ready.
```

### Install globally with `npx skills`

Requires Node.js 22.20+ (from [skills.sh](https://skills.sh)):

```bash
# Interactive global install (select your agents)
npx skills add anxkhn/apk-ad-remover -g

# Non-interactive global install for OpenCode / Claude Code
npx skills add anxkhn/apk-ad-remover --skill apk-ad-remover -g -y
```

### Manual install (OpenCode)

```bash
git clone https://github.com/anxkhn/apk-ad-remover.git ~/.config/opencode/skills/apk-ad-remover
```

---

## Architecture

```mermaid
flowchart TD
    A["Input: .apk / .xapk / .apks / .apkm / split folder / Package ID"] --> B{"Need download?"}
    B -- "Package ID" --> C["download: APKPure /b/XAPK/<pkg>"]
    C --> D["detect_apk_format() via ZIP central directory"]
    B -- "Local file or folder" --> D

    D -- "Split bundle (.xapk / .apks / .apkm / dir)" --> E["merge: APKEditor-1.4.9.jar<br/>-clean-meta -extractNativeLibs true"]
    E --> F["decompile: apktool d -j CPUs"]
    D -- "Standalone .apk" --> F

    F --> G["verify_ads.py: Baseline Scan & Signature-Check Detector"]
    G --> H{"Possible signature/integrity<br/>verification detected?"}
    H -- "Yes (Exit 3)" --> I["Stop & ask user before proceeding<br/>(no integrity bypass)"]
    I -- "User confirms" --> J["patch_ads.py: Parallel Multi-Pass Patcher"]
    H -- "No" --> J

    J --> K["verify_ads.py: Regex Verification Engine"]
    K --> L{"Blocking findings == 0?"}
    L -- "No (Exit 4)" --> M["Targeted override / smali edit<br/>(--extra-url, --stub-method, --disable-component)"]
    M --> K
    L -- "Yes (Exit 0)" --> N["build: apktool b -j CPUs"]

    N --> O["sign: uber-apk-signer-1.3.0.jar<br/>zipalign + v1/v2/v3 + --onlyVerify + ZIP check"]
    O --> P["install & cleanup<br/>(remind user to uninstall old APK first)"]
```

---

## Minimal requirements

| Dependency | Purpose | Install |
| --- | --- | --- |
| **Python 3.8+** | Runs orchestrator, patcher, and regex verifier (stdlib only) | Preinstalled or `uv python install` |
| **Java 17+** | Runs `apktool`, `APKEditor`, and `uber-apk-signer` | macOS: `brew install openjdk@21`<br/>Linux: `sudo apt install openjdk-21-jre-headless` |
| **apktool 2.8+** | Decompiles and rebuilds DEX + resources | macOS: `brew install apktool`<br/>Linux: [apktool releases](https://apktool.org) |
| **APKEditor 1.4.9** | Binary split-APK merger (`.xapk`/`.apks`/`.apkm`/dir) | Auto-downloaded & SHA-256 verified into `~/.cache/apk-ad-remover/` |
| **uber-apk-signer 1.3.0** | Built-in `zipalign` + v1/v2/v3 signing & verification | Auto-downloaded & SHA-256 verified into `~/.cache/apk-ad-remover/` |
| **adb** *(optional)* | Direct USB installation to Android devices | macOS: `brew install android-platform-tools`<br/>Linux: `sudo apt install adb` |

---

## CLI quickstart

```bash
# 1. Verify minimal dependencies and cache APKEditor + uber-apk-signer
python3 scripts/apk_ad_remover.py check-deps

# 2. Optional: download latest split bundle (.xapk) or standalone .apk
python3 scripts/apk_ad_remover.py download com.mobond.mindicator --output-dir ./apks

# 3. Run end-to-end (auto-merges split bundles, patches, verifies, builds, signs, cleans up)
python3 scripts/apk_ad_remover.py run ./apks/app.xapk \
  --output ./apks/app_no-ads-signed.apk \
  --cleanup
```

> [!IMPORTANT]
> Because the rebuilt APK is signed with a new certificate, Android rejects in-place upgrades over a Play Store installation. Always uninstall the original app first (which clears its local app data), then sideload the signed APK or run `adb install`.

---

## Subcommands & exit codes

| Subcommand | Description |
| --- | --- |
| `check-deps` | Verifies `python3`, `java`, `apktool`, `adb`, and caches + SHA-256 verifies `APKEditor` and `uber-apk-signer`. |
| `download <pkg>` | Downloads latest package from APKPure's `/b/XAPK/` endpoint (auto-falls back to `.apk` for non-split apps). |
| `merge <input>` | Merges `.xapk`, `.apks`, `.apkm`, or a directory of split `.apk` files into one standalone `.apk`. |
| `decompile <apk>` | Runs `apktool d -j <cpus>` into a validated, owned working directory. |
| `patch <workdir>` | Applies all ad-removal passes in parallel (`ProcessPoolExecutor`). |
| `verify <workdir>` | Runs the regex verification engine and possible signature-check detector. |
| `build <workdir>` | Recompiles with `apktool b -j <cpus>`, zipaligns, signs (`[v1, v2, v3]`), and verifies. |
| `install <apk>` | Checks `adb devices`, warns about uninstalling the old app, and installs with `-s <serial>` support. |
| `cleanup <workdir>` | Safely deletes an owned decompiled directory (requires both `apktool.yml` and `.apk_ad_remover_workdir`). |
| `run <input>` | Runs the entire pipeline end-to-end. |

<details>
<summary>Exit codes & patching passes</summary>

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success / `PASS` (zero known blocking ad matches remain) |
| `2` | Tool, dependency, usage, download, merge, decompile, build, or install error |
| `3` | Possible signature/integrity verification detected (confirm with user, then pass `--proceed-on-sig-check`) |
| `4` | Blocking ad findings remain after patching (inspect `[BLOCKING]` lines and re-run with overrides) |

### Patching passes (`scripts/patch_ads.py`)

1. **Manifest neutralization**: Disables ad `<activity>`, `<service>`, `<receiver>`, and `<provider>` entries (`android:enabled="false"`, never touching `MAIN`/`LAUNCHER`), removes `AD_ID` permission, and strips Play Bundle `isSplitRequired` / `requiredSplitTypes` attributes.
2. **Layout collapsing**: Collapses ad widgets (`AdView`, `NativeAdView`, etc.) in `res/layout*/` to `visibility="gone"` and `0.0dip` x `0.0dip`.
3. **AdMob unit ID zeroing**: Replaces hardcoded `ca-app-pub-<16>/<10>` ad unit IDs in `res/values*/` and `smali*/`.
4. **Smali endpoint corruption**: Corrupts `[HTTP]` and `[ALL_STRINGS]` ad URLs and service intents in-place (skipping XML `schemas`).
5. **AdMob refresh & ad-SDK offline patching**: Inverts AdMob's `"Ad is not visible. Not refreshing ad."` refresh check and forces `ConnectivityManager.getActiveNetworkInfo()` to `null` (`const/16`) inside ad SDKs.
6. **Scoped ad method stubbing**: Stubs ad SDK `load`/`show`/`initialize` void methods to `return-void` and boolean ad-check helpers to `return false` while preserving method-level annotations cleanly.

</details>

> [!WARNING]
> **Personal use only.** This skill is intended strictly for personal, educational, and own-device testing on APKs you own or have rights to modify. It does not bypass DRM, paid licenses, in-app purchases, or signature/integrity verification.

## License

[MIT](LICENSE)
