# Ad-removal patching architecture (reference)

How `scripts/patch_ads.py` and `scripts/verify_ads.py` strip ads from an `apktool`-decompiled Android APK for personal, own-device use.

## 1. Manifest component disabling (`AndroidManifest.xml`)

- Matches `<activity>`, `<service>`, `<receiver>`, and `<provider>` tags whose `android:name` matches `ad_sdk_signatures` in `reference/ad-patterns.json`.
- Sets `android:enabled="false"` instead of deleting or renaming classes, preventing `ClassNotFoundException` and stopping providers such as `MobileAdsInitProvider` from running at startup.
- Never disables the app's `MAIN`/`LAUNCHER` activity.
- Removes `com.google.android.gms.permission.AD_ID`.

## 2. Layout ad widget collapsing (`res/layout*/`)

- Locates ad view tags listed in `ad_layout_widgets` (such as `AdView`, `AdManagerAdView`, `NativeAdView`).
- Sets `android:visibility="gone"`, `android:layout_width="0.0dip"`, and `android:layout_height="0.0dip"` so empty banner containers do not reserve screen space.

## 3. AdMob unit ID neutralization (`res/values*/` and `smali*/`)

- Replaces hardcoded AdMob Ad Unit IDs (`ca-app-pub-<16 digits>/<10 digits>`) with `ca-app-pub-0000000000000000/0000000000`.
- Preserves AdMob App IDs (`ca-app-pub-<16 digits>~<10 digits>`) in `AndroidManifest.xml` so startup metadata checks do not crash if an initialization path is still referenced.

## 4. Smali string-pool ad endpoint corruption

- Scans `const-string` and `const-string/jumbo` literals, skipping XML namespace URIs containing `"schemas"`.
- For strings matching `http_ad_patterns` (requiring `http://` or `https://`) or `all_strings_ad_patterns`, decrements the last alphanumeric character of every matched substring by 1 (wrapping `a` -> `z`, `A` -> `Z`, `0` -> `9`) in a loop until no active match remains.

## 5. AdMob refresh branch inversion

- In ad SDK smali files containing `"Ad is not visible. Not refreshing ad."`, locates the preceding `if-eqz` within the same method and rewrites it to an unconditional `goto` so AdMob skips refreshing.

## 6. Ad-SDK offline patching

- Scoped strictly to ad SDK smali files (`ad_sdk_smali_prefixes`) and files containing explicit ad-SDK connectivity anchors (`offline_anchor_strings`).
- When `ConnectivityManager.getActiveNetworkInfo()` is immediately followed by `move-result-object <reg>` (ignoring blank lines, comments, and `.line` directives), replaces the `move-result-object` with `const/16 <reg>, 0x0` (`null`). Using `const/16` supports all register ranges (`v0..v255` and `p0..p255`) safely.

## 7. Ad method prologue stubbing

- Scoped to ad SDK smali prefixes (`ad_sdk_smali_prefixes`), exact class+method entries (`exact_void_stub_classes_methods`, `exact_bool_false_methods`), and user-supplied `--stub-method` overrides.
- Preserves method-level `.annotation ... .end annotation` blocks while skipping `.param ... .end param` blocks so parameter annotations are never duplicated onto the method.
- Replaces `void` (`V`) ad methods with `.locals 0` + `return-void`, and `boolean` (`Z`) ad methods with `.locals 1` + `const/4 v0, 0x0` + `return v0`.

## 8. Signature and integrity verification detection

- `verify_ads.py` scans all non-ad-SDK smali for common signature/integrity checks (`com/pairip/`, `PackageInfo.signatures`, `SigningInfo.getApkContentsSigners`, `SigningInfo.getSigningCertificateHistory`, `PackageManager.checkSignatures`, `PackageManager.hasSigningCertificate`, `Signature.toByteArray`, Play Integrity, SafetyNet).
- If detected, `apk_ad_remover.py run` exits with code `3` and prompts the user before proceeding, because re-signing an app that verifies its certificate can cause it to fail at runtime. This skill does not bypass signature or integrity verification.
