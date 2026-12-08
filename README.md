# apk-ad-remover

An Agent Skill (compatible with OpenCode and `skills.sh`) for stripping ads from user-owned Android APKs on personal devices using minimal dependencies (`apktool`, Java, `uber-apk-signer`, and pure Python 3 stdlib scripts).

## Install

```bash
npx skills add anxkhn/apk-ad-remover
```

Or copy this directory into `~/.config/opencode/skills/apk-ad-remover`.

## Requirements

- Python 3.8+ (standard library only, no `pip` packages)
- Java 17+ (`brew install openjdk@21` on macOS, `openjdk-21-jre-headless` on Linux)
- `apktool` 2.8+ (`brew install apktool`)
- `adb` (optional, for USB installation)
- Network access on first run to fetch and SHA-256 verify `uber-apk-signer-1.3.0.jar` into `~/.cache/apk-ad-remover/`

## Usage

```bash
# 1. Verify minimal dependencies and fetch uber-apk-signer
python3 scripts/apk_ad_remover.py check-deps

# 2. Run end-to-end (decompile, scan, patch, verify, build, sign, cleanup)
python3 scripts/apk_ad_remover.py run path/to/app.apk \
  --output path/to/app_no-ads-signed.apk \
  --cleanup
```

## What it does

- Uses all available CPU cores (`os.cpu_count()`) for `apktool -j` and parallel Python `ProcessPoolExecutor` smali patching/verification.
- Disables ad SDK components in `AndroidManifest.xml` (never disabling `MAIN`/`LAUNCHER` activities) and removes `AD_ID` permission.
- Collapses known ad view widgets (`AdView`, `NativeAdView`, etc.) in `res/layout*/`.
- Zeroes hardcoded AdMob Ad Unit IDs (`ca-app-pub-<16>/<10>`) in `res/values*/` and `smali*/`.
- Corrupts ad SDK endpoints/service strings, inverts AdMob refresh checks, applies scoped ad-SDK offline patches (`const/16`), and stubs ad SDK load/show/initialize methods.
- Detects possible signature/integrity verification checks (`PairIP`, `PackageInfo.signatures`, `SigningInfo`, Play Integrity, SafetyNet) and stops with exit code `3` to ask the user before proceeding rather than bypassing integrity controls.
- Runs a regex verification engine (`scripts/verify_ads.py`) before recompiling, zipaligning, and signing (`[v1, v2, v3]`).

## Disclaimer

For personal, educational, and own-device testing use only. Respect app developers and applicable terms of service. This tool does not bypass DRM, paid licenses, in-app purchases, or signature/integrity verification.

## License

MIT
