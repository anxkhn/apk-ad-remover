#!/usr/bin/env python3
"""Parallel regex-based ad verification & signature-check detector for Android APKs.

Scans AndroidManifest.xml, res/layout*/, res/values*/, and smali*/ for:
  - Active ad manifest components (blocking)
  - Visible ad layout widgets (blocking)
  - Hardcoded AdMob Ad Unit IDs in resources and smali (blocking)
  - Active ad URLs / service intents in smali (blocking)
  - Unstubbed ad methods in smali (blocking)
  - Possible signature/integrity verification checks across non-ad-SDK code (warning)
  - App-code ad SDK call sites (advisory)

Exit codes:
  0 = PASS (zero known blocking ad findings remain)
  2 = Usage / invalid apktool directory / scan error
  4 = FAIL (blocking active ad findings remain)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_PATTERNS = SCRIPT_DIR.parent / "reference" / "ad-patterns.json"

MANIFEST_COMP_RE = re.compile(
    r"<(?P<tag>activity|service|receiver|provider)\b(?P<attrs>(?:[^\"'>]|\"[^\"]*\"|'[^']*')*)>",
    re.DOTALL,
)
NAME_ATTR_RE = re.compile(r'android:name\s*=\s*["\']([^"\']+)["\']')
PACKAGE_ATTR_RE = re.compile(r'package\s*=\s*["\']([^"\']+)["\']')
CONST_STRING_RE = re.compile(
    r'^\s*const-string(?:/jumbo)?\s+[vp]\d+,\s*"((?:[^"\\]|\\.)*)"'
)
METHOD_HEADER_RE = re.compile(
    r"^\.method\s+(?:(?P<flags>.*?)\s+)?(?P<name>[^\s(]+)\((?P<params>[^)]*)\)(?P<ret>\S+)\s*$"
)
ADMOB_UNIT_ID_RE = re.compile(r"ca-app-pub-(?!0{16}/0{10})\d{16}/\d{10}")
SIG_CHECK_PATTERNS = [
    ("PackageInfo.signatures", re.compile(r"Landroid/content/pm/PackageInfo;->signatures:\[Landroid/content/pm/Signature;")),
    ("SigningInfo.getApkContentsSigners", re.compile(r"Landroid/content/pm/SigningInfo;->getApkContentsSigners\(\)\[Landroid/content/pm/Signature;")),
    ("SigningInfo.getSigningCertificateHistory", re.compile(r"Landroid/content/pm/SigningInfo;->getSigningCertificateHistory\(\)\[Landroid/content/pm/Signature;")),
    ("PackageManager.checkSignatures", re.compile(r"Landroid/content/pm/PackageManager;->checkSignatures\(")),
    ("PackageManager.hasSigningCertificate", re.compile(r"Landroid/content/pm/PackageManager;->hasSigningCertificate\(")),
    ("Signature.toByteArray", re.compile(r"Landroid/content/pm/Signature;->toByteArray\(\)\[B")),
    ("PlayIntegrity", re.compile(r"Lcom/google/android/play/core/integrity/IntegrityManager;->requestIntegrityToken")),
    ("SafetyNetAttestation", re.compile(r"Lcom/google/android/gms/safetynet/SafetyNetClient;->attest")),
]
IGNORE_SIG_LIB_PREFIXES = (
    "androidx/",
    "android/support/",
    "com/google/android/gms/common/",
    "com/google/android/gms/dynamite/",
    "com/google/android/gms/measurement/",
    "com/google/firebase/",
    "com/facebook/internal/",
    "kotlin/",
    "kotlinx/",
)


def load_patterns(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def validate_apk_dir(apk_dir: Path) -> None:
    if not apk_dir.is_dir():
        raise FileNotFoundError(f"Directory not found: {apk_dir}")
    if not (apk_dir / "apktool.yml").is_file() or not (apk_dir / "AndroidManifest.xml").is_file():
        raise ValueError(
            f"Not a valid apktool-decompiled directory (missing apktool.yml or AndroidManifest.xml): {apk_dir}"
        )


def detect_app_package(apk_dir: Path) -> str | None:
    manifest = apk_dir / "AndroidManifest.xml"
    text = manifest.read_text(encoding="utf-8", errors="surrogateescape")
    m = PACKAGE_ATTR_RE.search(text)
    return m.group(1) if m else None


def find_launcher_activities(manifest_text: str) -> set[str]:
    launchers: set[str] = set()
    block_re = re.compile(r"<activity\b(?P<attrs>(?:[^\"'>]|\"[^\"]*\"|'[^']*')*)>(?P<body>.*?)</activity>", re.DOTALL)
    for m in block_re.finditer(manifest_text):
        body = m.group("body")
        if "android.intent.action.MAIN" in body and "android.intent.category.LAUNCHER" in body:
            nm = NAME_ATTR_RE.search(m.group("attrs"))
            if nm:
                launchers.add(nm.group(1))
    return launchers


def check_manifest(
    apk_dir: Path, patterns: dict, extra_components: list[str]
) -> list[dict]:
    findings: list[dict] = []
    manifest = apk_dir / "AndroidManifest.xml"
    text = manifest.read_text(encoding="utf-8", errors="surrogateescape")
    sigs = list(patterns["ad_sdk_signatures"]) + list(extra_components)
    launchers = find_launcher_activities(text)

    for match in MANIFEST_COMP_RE.finditer(text):
        tag = match.group("tag")
        attrs = match.group("attrs")
        nm = NAME_ATTR_RE.search(attrs)
        if not nm:
            continue
        comp_name = nm.group(1)
        if tag == "activity" and comp_name in launchers:
            continue
        if not any(sig in comp_name for sig in sigs):
            continue
        if re.search(r'android:enabled\s*=\s*["\']false["\']', attrs):
            continue
        line_no = text.count("\n", 0, match.start()) + 1
        findings.append(
            {
                "category": "manifest_ad_components",
                "file": "AndroidManifest.xml",
                "line": line_no,
                "detail": f"Active ad <{tag}>: {comp_name}",
            }
        )
    return findings


def check_layouts(apk_dir: Path, patterns: dict) -> list[dict]:
    findings: list[dict] = []
    res_dir = apk_dir / "res"
    if not res_dir.exists():
        return findings

    widgets = patterns["ad_layout_widgets"]
    widget_pat = re.compile(
        r"<(?P<tag>" + "|".join(re.escape(w) for w in widgets) + r")(?=\s|/|>)(?P<attrs>(?:[^\"'>]|\"[^\"]*\"|'[^']*')*)>",
        re.DOTALL,
    )

    for xml_path in sorted(res_dir.glob("layout*/*.xml")):
        text = xml_path.read_text(encoding="utf-8", errors="surrogateescape")
        if not any(w in text for w in widgets):
            continue
        for match in widget_pat.finditer(text):
            attrs = match.group("attrs")
            has_gone = bool(re.search(r'android:visibility\s*=\s*["\']gone["\']', attrs))
            has_w = bool(re.search(r'android:layout_width\s*=\s*["\']0(?:\.0)?d(?:ip|p)["\']', attrs))
            has_h = bool(re.search(r'android:layout_height\s*=\s*["\']0(?:\.0)?d(?:ip|p)["\']', attrs))
            if has_gone and has_w and has_h:
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append(
                {
                    "category": "layout_ad_views",
                    "file": xml_path.relative_to(apk_dir).as_posix(),
                    "line": line_no,
                    "detail": f"Uncollapsed ad view widget: {match.group('tag')}",
                }
            )
    return findings


def check_res_values(apk_dir: Path) -> list[dict]:
    findings: list[dict] = []
    res_dir = apk_dir / "res"
    if not res_dir.exists():
        return findings

    for xml_path in sorted(res_dir.glob("values*/*.xml")):
        text = xml_path.read_text(encoding="utf-8", errors="surrogateescape")
        if "ca-app-pub-" not in text:
            continue
        for match in ADMOB_UNIT_ID_RE.finditer(text):
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append(
                {
                    "category": "res_ad_unit_ids",
                    "file": xml_path.relative_to(apk_dir).as_posix(),
                    "line": line_no,
                    "detail": f"Active AdMob unit ID: {match.group(0)}",
                }
            )
    return findings


def is_method_stubbed(body_lines: list[str], ret: str) -> bool:
    code: list[str] = []
    in_ann = False
    in_param = False
    for ln in body_lines:
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(".param "):
            in_param = True
            continue
        if in_param:
            if stripped == ".end param":
                in_param = False
            continue
        if stripped.startswith(".annotation "):
            in_ann = True
            continue
        if in_ann:
            if stripped == ".end annotation":
                in_ann = False
            continue
        if stripped.startswith("."):
            continue
        code.append(stripped)

    if ret == "V":
        return code == ["return-void"]
    if ret == "Z":
        if len(code) != 2:
            return False
        m_const = re.match(r"^const/(?:4|16)\s+([vp]\d+),\s*0x0$", code[0])
        m_ret = re.match(r"^return\s+([vp]\d+)$", code[1])
        return bool(m_const and m_ret and m_const.group(1) == m_ret.group(1))
    return False


def matches_exact_class(rel_smali: str, cls_prefix: str) -> bool:
    return rel_smali == f"{cls_prefix}.smali" or rel_smali.startswith(f"{cls_prefix}$")


def parse_stub_specs(specs: list[str]) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for spec in specs:
        if ":" in spec:
            cls_part, m_part = spec.split(":", 1)
            parsed.append((cls_part.strip(), m_part.strip()))
        else:
            parsed.append((spec.strip(), "*"))
    return parsed


def _scan_smali_batch(
    batch: list[tuple[str, str, str]],
    patterns: dict,
    app_pkg_prefix: str | None,
    extra_urls: list[str],
    parsed_stubs: list[tuple[str, str]],
) -> dict[str, list[dict]]:
    buckets: dict[str, list[dict]] = {
        "smali_ad_urls": [],
        "smali_ad_unit_ids": [],
        "smali_ad_methods": [],
        "smali_app_ad_calls": [],
        "signature_checks": [],
    }

    http_pats = list(patterns["http_ad_patterns"]) + list(extra_urls)
    all_pats = patterns["all_strings_ad_patterns"]
    ad_prefixes = patterns["ad_sdk_smali_prefixes"]
    void_stubs = set(patterns["void_stub_methods"])
    bool_stubs = set(patterns["bool_stub_methods"])
    exact_void = [tuple(x) for x in patterns["exact_void_stub_classes_methods"]]
    exact_bool = set(patterns["exact_bool_false_methods"])

    invoke_ad_re = re.compile(
        r"invoke-\S+\s+\{[^}]*\},\s+L("
        + "|".join(re.escape(p) for p in ad_prefixes)
        + r")[^;]+;->(\S+)"
    )

    for fpath_str, rel_from_smali, rel_from_apk in batch:
        fpath = Path(fpath_str)
        is_ad_sdk = any(rel_from_smali.startswith(p) for p in ad_prefixes)
        is_app_code = bool(app_pkg_prefix and rel_from_smali.startswith(app_pkg_prefix))
        is_ignored_sig_lib = any(rel_from_smali.startswith(p) for p in IGNORE_SIG_LIB_PREFIXES)

        if rel_from_smali.startswith("com/pairip/"):
            buckets["signature_checks"].append(
                {
                    "category": "signature_checks",
                    "file": rel_from_apk,
                    "line": 1,
                    "detail": "PairIP anti-tamper class detected (Google Play license/integrity wrapper)",
                }
            )

        text = fpath.read_text(encoding="utf-8", errors="surrogateescape")
        lines = text.splitlines()
        class_desc = "L" + rel_from_smali[:-6] + ";"

        # 1. Active ad URL/service strings & AdMob unit IDs
        for lineno, line in enumerate(lines, start=1):
            cm = CONST_STRING_RE.match(line)
            if not cm:
                continue
            val = cm.group(1)
            if "schemas" in val:
                continue

            um = ADMOB_UNIT_ID_RE.search(val)
            if um:
                buckets["smali_ad_unit_ids"].append(
                    {
                        "category": "smali_ad_unit_ids",
                        "file": rel_from_apk,
                        "line": lineno,
                        "detail": f"Active AdMob unit ID: {um.group(0)}",
                    }
                )

            matched_pat = None
            if "http://" in val or "https://" in val:
                for pat in http_pats:
                    if pat in val:
                        matched_pat = pat
                        break
            if matched_pat is None:
                for pat in all_pats:
                    if pat in val:
                        matched_pat = pat
                        break
            if matched_pat:
                buckets["smali_ad_urls"].append(
                    {
                        "category": "smali_ad_urls",
                        "file": rel_from_apk,
                        "line": lineno,
                        "detail": f"Matched '{matched_pat}' in \"{val[:120]}\"",
                    }
                )

        # 2. Unstubbed ad methods
        i = 0
        n = len(lines)
        while i < n:
            m = METHOD_HEADER_RE.match(lines[i])
            if m:
                flags = m.group("flags") or ""
                flag_tokens = set(flags.split())
                name = m.group("name")
                params = m.group("params")
                ret = m.group("ret")
                if "abstract" not in flag_tokens and "native" not in flag_tokens and name not in ("<init>", "<clinit>"):
                    full_sig = f"{class_desc}->{name}({params}){ret}"
                    should_check = False
                    if full_sig in exact_bool:
                        should_check = True
                    elif any(
                        matches_exact_class(rel_from_smali, cp) and name == mn and ret == "V"
                        for cp, mn in exact_void
                    ):
                        should_check = True
                    elif any(
                        cs.replace(".", "/") in rel_from_smali and (mn == "*" or name == mn) and ret in ("V", "Z")
                        for cs, mn in parsed_stubs
                    ):
                        should_check = True
                    elif is_ad_sdk:
                        if ret == "V" and (name in void_stubs or name in ("load", "show", "preload")):
                            should_check = True
                        elif ret == "Z" and name in bool_stubs:
                            should_check = True

                    if should_check:
                        body: list[str] = []
                        j = i + 1
                        while j < n and not lines[j].startswith(".end method"):
                            body.append(lines[j])
                            j += 1
                        if not is_method_stubbed(body, ret):
                            buckets["smali_ad_methods"].append(
                                {
                                    "category": "smali_ad_methods",
                                    "file": rel_from_apk,
                                    "line": i + 1,
                                    "detail": f"Unstubbed ad method: {name}({params}){ret}",
                                }
                            )
                        i = j + 1
                        continue
            i += 1

        # 3. Advisory app-code ad SDK calls
        if is_app_code and not is_ad_sdk:
            for lineno, line in enumerate(lines, start=1):
                if invoke_ad_re.search(line):
                    buckets["smali_app_ad_calls"].append(
                        {
                            "category": "smali_app_ad_calls",
                            "file": rel_from_apk,
                            "line": lineno,
                            "detail": line.strip()[:140],
                        }
                    )

        # 4. Possible signature/integrity verification checks (all non-ad-SDK, non-boilerplate code)
        if not is_ad_sdk and not is_ignored_sig_lib:
            for lineno, line in enumerate(lines, start=1):
                for label, sig_re in SIG_CHECK_PATTERNS:
                    if sig_re.search(line):
                        buckets["signature_checks"].append(
                            {
                                "category": "signature_checks",
                                "file": rel_from_apk,
                                "line": lineno,
                                "detail": f"Possible {label} check: {line.strip()[:120]}",
                            }
                        )

    return buckets


def check_smali(
    apk_dir: Path,
    patterns: dict,
    app_pkg: str | None,
    extra_urls: list[str],
    parsed_stubs: list[tuple[str, str]],
    jobs: int | None = None,
) -> dict[str, list[dict]]:
    workers = max(1, jobs or os.cpu_count() or 4)
    app_pkg_prefix = app_pkg.replace(".", "/") + "/" if app_pkg else None

    smali_items: list[tuple[str, str, str]] = []
    for smali_root in sorted(apk_dir.glob("smali*")):
        if not smali_root.is_dir():
            continue
        for root, _, files in os.walk(smali_root, onerror=lambda err: (_ for _ in ()).throw(err)):
            for fname in files:
                if fname.endswith(".smali"):
                    fpath = Path(root) / fname
                    smali_items.append(
                        (
                            str(fpath),
                            fpath.relative_to(smali_root).as_posix(),
                            fpath.relative_to(apk_dir).as_posix(),
                        )
                    )

    if workers == 1 or len(smali_items) < 200:
        return _scan_smali_batch(smali_items, patterns, app_pkg_prefix, extra_urls, parsed_stubs)

    merged: dict[str, list[dict]] = {
        "smali_ad_urls": [],
        "smali_ad_unit_ids": [],
        "smali_ad_methods": [],
        "smali_app_ad_calls": [],
        "signature_checks": [],
    }
    chunk_size = max(1, (len(smali_items) + workers - 1) // workers)
    batches = [
        smali_items[i : i + chunk_size] for i in range(0, len(smali_items), chunk_size)
    ]
    try:
        with concurrent.futures.ProcessPoolExecutor(max_workers=workers) as pool:
            futs = [
                pool.submit(_scan_smali_batch, b, patterns, app_pkg_prefix, extra_urls, parsed_stubs)
                for b in batches
            ]
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                for k, items in res.items():
                    merged[k].extend(items)
    except (PermissionError, OSError):
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [
                pool.submit(_scan_smali_batch, b, patterns, app_pkg_prefix, extra_urls, parsed_stubs)
                for b in batches
            ]
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                for k, items in res.items():
                    merged[k].extend(items)

    for k in merged:
        merged[k].sort(key=lambda x: (x["file"], x["line"]))
    return merged


def verify_apk_dir(
    apk_dir: Path,
    patterns: dict,
    strict_app_calls: bool = False,
    extra_urls: list[str] | None = None,
    extra_stubs: list[str] | None = None,
    extra_components: list[str] | None = None,
    jobs: int | None = None,
) -> dict:
    validate_apk_dir(apk_dir)
    extra_urls = extra_urls or []
    extra_components = extra_components or []
    parsed_stubs = parse_stub_specs(extra_stubs or [])

    app_pkg = detect_app_package(apk_dir)
    manifest_findings = check_manifest(apk_dir, patterns, extra_components)
    layout_findings = check_layouts(apk_dir, patterns)
    res_findings = check_res_values(apk_dir)
    smali_buckets = check_smali(apk_dir, patterns, app_pkg, extra_urls, parsed_stubs, jobs=jobs)

    blocking_count = (
        len(manifest_findings)
        + len(layout_findings)
        + len(res_findings)
        + len(smali_buckets["smali_ad_urls"])
        + len(smali_buckets["smali_ad_unit_ids"])
        + len(smali_buckets["smali_ad_methods"])
        + (len(smali_buckets["smali_app_ad_calls"]) if strict_app_calls else 0)
    )

    return {
        "apk_dir": str(apk_dir),
        "app_package": app_pkg,
        "status": "PASS" if blocking_count == 0 else "FAIL",
        "blocking_findings": blocking_count,
        "signature_verification_detected": len(smali_buckets["signature_checks"]) > 0,
        "counts": {
            "manifest_ad_components": len(manifest_findings),
            "layout_ad_views": len(layout_findings),
            "res_ad_unit_ids": len(res_findings),
            "smali_ad_urls": len(smali_buckets["smali_ad_urls"]),
            "smali_ad_unit_ids": len(smali_buckets["smali_ad_unit_ids"]),
            "smali_ad_methods": len(smali_buckets["smali_ad_methods"]),
            "signature_checks": len(smali_buckets["signature_checks"]),
            "smali_app_ad_calls": len(smali_buckets["smali_app_ad_calls"]),
        },
        "findings": {
            "manifest_ad_components": manifest_findings,
            "layout_ad_views": layout_findings,
            "res_ad_unit_ids": res_findings,
            "smali_ad_urls": smali_buckets["smali_ad_urls"],
            "smali_ad_unit_ids": smali_buckets["smali_ad_unit_ids"],
            "smali_ad_methods": smali_buckets["smali_ad_methods"],
            "signature_checks": smali_buckets["signature_checks"],
            "smali_app_ad_calls": smali_buckets["smali_app_ad_calls"],
        },
    }


def print_report(report: dict, strict_app_calls: bool = False, max_items: int = 20) -> None:
    status_note = "zero known blocking matches" if report["blocking_findings"] == 0 else f"{report['blocking_findings']} blocking findings"
    print(f"Verification status: {report['status']} ({status_note})")
    print(f"App package:         {report['app_package'] or 'unknown'}")
    if report["signature_verification_detected"]:
        print(
            f"WARNING:             Possible signature/integrity checks detected "
            f"({report['counts']['signature_checks']} hits). Re-signing may break this app."
        )
    for cat, items in report["findings"].items():
        if cat == "signature_checks":
            tag = "WARNING"
        elif cat == "smali_app_ad_calls" and not strict_app_calls:
            tag = "ADVISORY"
        else:
            tag = "BLOCKING"
        print(f"\n[{tag}] {cat}: {len(items)}")
        for item in items[:max_items]:
            print(f"  - {item['file']}:{item['line']} -> {item['detail']}")
        if len(items) > max_items:
            print(f"  ... and {len(items) - max_items} more")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify ad removal and detect possible signature checks in an apktool-decompiled APK directory."
    )
    parser.add_argument("apk_dir", type=Path, help="Path to apktool-decompiled directory")
    parser.add_argument("--patterns", type=Path, default=DEFAULT_PATTERNS, help="Path to ad-patterns.json")
    parser.add_argument("--extra-url", action="append", default=[])
    parser.add_argument("--stub-method", action="append", default=[])
    parser.add_argument("--disable-component", action="append", default=[])
    parser.add_argument("-j", "--jobs", type=int, default=None, help="Parallel worker count (default: all CPUs)")
    parser.add_argument(
        "--strict-app-calls",
        action="store_true",
        help="Treat app-code ad SDK call sites as blocking failures",
    )
    parser.add_argument("--max-items", type=int, default=20, help="Max findings to print per category")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()

    try:
        patterns = load_patterns(args.patterns)
        report = verify_apk_dir(
            args.apk_dir,
            patterns,
            strict_app_calls=args.strict_app_calls,
            extra_urls=args.extra_url,
            extra_stubs=args.stub_method,
            extra_components=args.disable_component,
            jobs=args.jobs,
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report, strict_app_calls=args.strict_app_calls, max_items=args.max_items)

    return 0 if report["blocking_findings"] == 0 else 4


if __name__ == "__main__":
    raise SystemExit(main())
