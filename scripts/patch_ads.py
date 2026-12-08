#!/usr/bin/env python3
"""Parallel ad-removal patcher for apktool-decompiled Android APK directories.

Implements non-root APK-rebuilding ad-removal passes:
  1. Manifest ad component disabling (android:enabled="false") & AD_ID removal
  2. Layout ad widget collapsing (visibility=gone, 0.0dip x 0.0dip)
  3. Resource & smali AdMob Ad Unit ID zeroing (ca-app-pub-<16>/<10>)
  4. Smali string-pool ad URL & service corruption (all matches in one pass)
  5. AdMob visibility/refresh branch inversion
  6. Targeted ad-SDK offline patching (const/16, safe for all register ranges)
  7. Scoped ad method prologue stubbing (preserves method annotations safely)
  8. Custom app-specific overrides (--extra-url, --stub-method, --disable-component)

Uses Python 3 standard library only and parallelizes smali patching across CPU cores.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_PATTERNS = SCRIPT_DIR.parent / "reference" / "ad-patterns.json"

CONST_STRING_RE = re.compile(
    r'^(\s*const-string(?:/jumbo)?\s+[vp]\d+,\s*")((?:[^"\\]|\\.)*)(".*)$'
)
METHOD_HEADER_RE = re.compile(
    r"^\.method\s+(?:(?P<flags>.*?)\s+)?(?P<name>[^\s(]+)\((?P<params>[^)]*)\)(?P<ret>\S+)\s*$"
)
MANIFEST_COMP_RE = re.compile(
    r"<(?P<tag>activity|service|receiver|provider)\b(?P<attrs>(?:[^\"'>]|\"[^\"]*\"|'[^']*')*)>",
    re.DOTALL,
)
NAME_ATTR_RE = re.compile(r'android:name\s*=\s*["\']([^"\']+)["\']')
ENABLED_ATTR_RE = re.compile(r'android:enabled\s*=\s*["\'][^"\']*["\']')
AD_ID_PERM_RE = re.compile(
    r'\s*<uses-permission\b[^>]*android:name\s*=\s*["\']com\.google\.android\.gms\.permission\.AD_ID["\'][^>]*(?:/>|>\s*</uses-permission>)\s*',
    re.DOTALL,
)
MANIFEST_SPLIT_ATTRS_RE = re.compile(
    r'\s+android:(?:isSplitRequired|requiredSplitTypes|splitTypes)\s*=\s*["\'][^"\']*["\']'
)
SPLITS_REQUIRED_META_RE = re.compile(
    r'\s*<meta-data\b[^>]*android:name\s*=\s*["\']com\.android\.vending\.splits\.required["\'][^>]*(?:/>|>\s*</meta-data>)\s*',
    re.DOTALL,
)
ADMOB_UNIT_ID_RE = re.compile(r"ca-app-pub-(?!0{16}/0{10})\d{16}/\d{10}")
ADMOB_ZERO_UNIT = "ca-app-pub-0000000000000000/0000000000"


def load_patterns(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def atomic_write_text(path: Path, content: str, errors: str = "surrogateescape") -> None:
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors=errors) as fh:
            fh.write(content)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def corrupt_all_occurrences(text: str, needle: str) -> str:
    """Decrement the last alphanumeric char of every occurrence of needle in text."""
    if not needle or needle not in text:
        return text
    sub = list(needle)
    changed = False
    for pos in range(len(sub) - 1, -1, -1):
        ch = sub[pos]
        if "b" <= ch <= "z" or "B" <= ch <= "Z" or "1" <= ch <= "9":
            sub[pos] = chr(ord(ch) - 1)
            changed = True
            break
        if ch == "a":
            sub[pos] = "z"
            changed = True
            break
        if ch == "A":
            sub[pos] = "Z"
            changed = True
            break
        if ch == "0":
            sub[pos] = "9"
            changed = True
            break
    if not changed:
        return text
    corrupted = "".join(sub)
    return text.replace(needle, corrupted)


def extract_code_lines(body_lines: list[str]) -> list[str]:
    """Return executable smali instructions, skipping directives, comments, and annotations."""
    code: list[str] = []
    in_ann = False
    in_param = False
    for line in body_lines:
        stripped = line.strip()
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
    return code


def extract_method_annotations(body_lines: list[str]) -> list[str]:
    """Keep top-level method .annotation blocks, skipping .param blocks and deduplicating."""
    kept: list[str] = []
    seen_headers: set[str] = set()
    in_param = False
    in_ann = False
    current_ann: list[str] = []
    current_header = ""

    for line in body_lines:
        stripped = line.strip()
        if stripped.startswith(".param "):
            in_param = True
            continue
        if in_param:
            if stripped == ".end param":
                in_param = False
            continue
        if stripped.startswith(".annotation "):
            in_ann = True
            current_ann = [line]
            current_header = stripped
        elif in_ann:
            current_ann.append(line)
            if stripped == ".end annotation":
                in_ann = False
                if current_header not in seen_headers:
                    seen_headers.add(current_header)
                    kept.extend(current_ann)
                current_ann = []
                current_header = ""
    return kept


def find_launcher_activities(manifest_text: str) -> set[str]:
    """Return android:name values of activities that have MAIN + LAUNCHER intent filters."""
    launchers: set[str] = set()
    block_re = re.compile(r"<activity\b(?P<attrs>(?:[^\"'>]|\"[^\"]*\"|'[^']*')*)>(?P<body>.*?)</activity>", re.DOTALL)
    for m in block_re.finditer(manifest_text):
        body = m.group("body")
        if "android.intent.action.MAIN" in body and "android.intent.category.LAUNCHER" in body:
            nm = NAME_ATTR_RE.search(m.group("attrs"))
            if nm:
                launchers.add(nm.group(1))
    return launchers


def patch_manifest(
    apk_dir: Path,
    patterns: dict,
    extra_components: list[str],
    dry_run: bool,
    verbose: bool = False,
) -> dict:
    manifest_path = apk_dir / "AndroidManifest.xml"
    stats = {"components_disabled": 0, "ad_id_permission_removed": 0, "disabled_names": []}
    if not manifest_path.exists():
        return stats

    original = manifest_path.read_text(encoding="utf-8", errors="surrogateescape")
    sigs = list(patterns["ad_sdk_signatures"]) + list(extra_components)
    launchers = find_launcher_activities(original)

    def replace_comp(match: re.Match) -> str:
        tag = match.group("tag")
        attrs = match.group("attrs")
        name_m = NAME_ATTR_RE.search(attrs)
        if not name_m:
            return match.group(0)
        comp_name = name_m.group(1)
        if tag == "activity" and comp_name in launchers:
            return match.group(0)
        if not any(sig in comp_name for sig in sigs):
            return match.group(0)
        if re.search(r'android:enabled\s*=\s*["\']false["\']', attrs):
            return match.group(0)

        stats["components_disabled"] += 1
        stats["disabled_names"].append(f"{tag}:{comp_name}")
        if verbose:
            print(f"  [manifest] disable <{tag}> {comp_name}")

        if ENABLED_ATTR_RE.search(attrs):
            new_attrs = ENABLED_ATTR_RE.sub('android:enabled="false"', attrs, count=1)
        else:
            if attrs.rstrip().endswith("/"):
                new_attrs = attrs.rstrip()[:-1].rstrip() + ' android:enabled="false" /'
            else:
                new_attrs = attrs.rstrip() + ' android:enabled="false"'
        return f"<{tag}{new_attrs}>"

    updated = MANIFEST_COMP_RE.sub(replace_comp, original)
    updated, perm_count = AD_ID_PERM_RE.subn("\n", updated)
    stats["ad_id_permission_removed"] = perm_count
    if perm_count and verbose:
        print(f"  [manifest] removed AD_ID permission ({perm_count})")

    # Strip Play Bundle split-required attributes so aapt2 does not inject
    # android:isSplitRequired="true" into a rebuilt standalone APK.
    updated, split_attr_count = MANIFEST_SPLIT_ATTRS_RE.subn("", updated)
    updated, split_meta_count = SPLITS_REQUIRED_META_RE.subn("\n", updated)
    stats["split_attrs_removed"] = split_attr_count + split_meta_count
    if (split_attr_count or split_meta_count) and verbose:
        print(f"  [manifest] removed {split_attr_count + split_meta_count} split-required manifest entries")

    if updated != original and not dry_run:
        atomic_write_text(manifest_path, updated)
    return stats


def patch_layouts(
    apk_dir: Path, patterns: dict, dry_run: bool, verbose: bool = False
) -> dict:
    stats = {"layouts_modified": 0, "ad_views_collapsed": 0}
    res_dir = apk_dir / "res"
    if not res_dir.exists():
        return stats

    widgets = patterns["ad_layout_widgets"]
    widget_pat = re.compile(
        r"<(?P<tag>" + "|".join(re.escape(w) for w in widgets) + r")(?=\s|/|>)(?P<attrs>(?:[^\"'>]|\"[^\"]*\"|'[^']*')*)>",
        re.DOTALL,
    )

    for xml_path in sorted(res_dir.glob("layout*/*.xml")):
        original = xml_path.read_text(encoding="utf-8", errors="surrogateescape")
        if not any(w in original for w in widgets):
            continue

        def collapse_view(match: re.Match) -> str:
            tag = match.group("tag")
            attrs = match.group("attrs")
            has_gone = bool(re.search(r'android:visibility\s*=\s*["\']gone["\']', attrs))
            has_w = bool(re.search(r'android:layout_width\s*=\s*["\']0(?:\.0)?d(?:ip|p)["\']', attrs))
            has_h = bool(re.search(r'android:layout_height\s*=\s*["\']0(?:\.0)?d(?:ip|p)["\']', attrs))
            if has_gone and has_w and has_h:
                return match.group(0)

            stats["ad_views_collapsed"] += 1
            if verbose:
                print(f"  [layout] collapse {tag} in {xml_path.relative_to(apk_dir)}")
            new_attrs = attrs
            for attr_name, target_val in (
                ("android:visibility", "gone"),
                ("android:layout_width", "0.0dip"),
                ("android:layout_height", "0.0dip"),
            ):
                attr_re = re.compile(rf'{re.escape(attr_name)}\s*=\s*["\'][^"\']*["\']')
                if attr_re.search(new_attrs):
                    new_attrs = attr_re.sub(f'{attr_name}="{target_val}"', new_attrs, count=1)
                else:
                    if new_attrs.rstrip().endswith("/"):
                        new_attrs = new_attrs.rstrip()[:-1].rstrip() + f' {attr_name}="{target_val}" /'
                    else:
                        new_attrs = new_attrs.rstrip() + f' {attr_name}="{target_val}"'
            return f"<{tag}{new_attrs}>"

        updated = widget_pat.sub(collapse_view, original)
        if updated != original:
            stats["layouts_modified"] += 1
            if not dry_run:
                atomic_write_text(xml_path, updated)

    return stats


def patch_res_values(apk_dir: Path, dry_run: bool, verbose: bool = False) -> dict:
    """Neutralize hardcoded AdMob Ad Unit IDs (ca-app-pub-<16>/<10>) in res/values*/."""
    stats = {"value_files_modified": 0, "ad_unit_ids_neutralized": 0}
    res_dir = apk_dir / "res"
    if not res_dir.exists():
        return stats

    for xml_path in sorted(res_dir.glob("values*/*.xml")):
        original = xml_path.read_text(encoding="utf-8", errors="surrogateescape")
        if "ca-app-pub-" not in original:
            continue
        updated, count = ADMOB_UNIT_ID_RE.subn(ADMOB_ZERO_UNIT, original)
        if count > 0:
            stats["value_files_modified"] += 1
            stats["ad_unit_ids_neutralized"] += count
            if verbose:
                print(f"  [res] neutralized {count} AdMob unit ID(s) in {xml_path.relative_to(apk_dir)}")
            if not dry_run:
                atomic_write_text(xml_path, updated)
    return stats


def matches_exact_class(rel_smali: str, cls_prefix: str) -> bool:
    return rel_smali == f"{cls_prefix}.smali" or rel_smali.startswith(f"{cls_prefix}$")


def should_stub_method(
    rel_smali: str,
    class_desc: str,
    method_name: str,
    params: str,
    ret: str,
    flags: str,
    is_ad_sdk: bool,
    patterns: dict,
    extra_stubs: list[tuple[str, str]],
) -> str | None:
    flag_tokens = set(flags.split()) if flags else set()
    if "abstract" in flag_tokens or "native" in flag_tokens:
        return None
    if method_name in ("<init>", "<clinit>"):
        return None

    full_sig = f"{class_desc}->{method_name}({params}){ret}"
    if full_sig in patterns["exact_bool_false_methods"]:
        return "Z"

    for cls_prefix, m_name in patterns["exact_void_stub_classes_methods"]:
        if matches_exact_class(rel_smali, cls_prefix) and method_name == m_name and ret == "V":
            return "V"

    for cls_sub, m_name in extra_stubs:
        norm_sub = cls_sub.replace(".", "/")
        if norm_sub in rel_smali and (m_name == "*" or method_name == m_name):
            if ret in ("V", "Z"):
                return ret

    if is_ad_sdk:
        if ret == "V" and (method_name in patterns["void_stub_methods"] or method_name in ("load", "show", "preload")):
            return "V"
        if ret == "Z" and method_name in patterns["bool_stub_methods"]:
            return "Z"

    return None


def patch_smali_file(
    smali_path: Path,
    rel_smali: str,
    patterns: dict,
    extra_urls: list[str],
    extra_stubs: list[tuple[str, str]],
    dry_run: bool,
    verbose: bool = False,
) -> tuple[dict, list[str]]:
    stats = {
        "strings_corrupted": 0,
        "ad_unit_ids_neutralized": 0,
        "methods_stubbed": 0,
        "offline_patched": 0,
        "refresh_branch_inverted": 0,
    }
    logs: list[str] = []
    original = smali_path.read_text(encoding="utf-8", errors="surrogateescape")
    lines = original.splitlines(keepends=True)

    is_ad_sdk = any(rel_smali.startswith(p) for p in patterns["ad_sdk_smali_prefixes"])
    has_offline_anchor = is_ad_sdk or any(
        anchor in original for anchor in patterns["offline_anchor_strings"]
    )
    has_refresh_anchor = is_ad_sdk and "Ad is not visible. Not refreshing ad." in original

    class_desc = "L" + rel_smali[:-6] + ";"
    http_pats = list(patterns["http_ad_patterns"]) + list(extra_urls)
    all_pats = list(patterns["all_strings_ad_patterns"])

    # Pass 1: Method stubbing
    out_lines: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        m = METHOD_HEADER_RE.match(line.rstrip("\r\n"))
        if m:
            method_name = m.group("name")
            params = m.group("params")
            ret = m.group("ret")
            flags = m.group("flags") or ""
            stub_kind = should_stub_method(
                rel_smali,
                class_desc,
                method_name,
                params,
                ret,
                flags,
                is_ad_sdk,
                patterns,
                extra_stubs,
            )
            if stub_kind is not None:
                body: list[str] = []
                j = i + 1
                while j < n and not lines[j].startswith(".end method"):
                    body.append(lines[j])
                    j += 1
                if j < n:
                    code_only = extract_code_lines(body)
                    already_stubbed = (
                        (stub_kind == "V" and code_only == ["return-void"])
                        or (stub_kind == "Z" and code_only == ["const/4 v0, 0x0", "return v0"])
                    )
                    if not already_stubbed:
                        kept_anns = extract_method_annotations(body)
                        out_lines.append(line)
                        if stub_kind == "V":
                            out_lines.append("    .locals 0\n")
                            out_lines.extend(kept_anns)
                            out_lines.append("    return-void\n")
                        else:
                            out_lines.append("    .locals 1\n")
                            out_lines.extend(kept_anns)
                            out_lines.append("    const/4 v0, 0x0\n")
                            out_lines.append("    return v0\n")
                        out_lines.append(lines[j])
                        stats["methods_stubbed"] += 1
                        if verbose:
                            logs.append(f"  [smali:stub:{stub_kind}] {rel_smali} -> {method_name}({params}){ret}")
                        i = j + 1
                        continue
        out_lines.append(line)
        i += 1

    lines = out_lines

    # Pass 2: String corruption + AdMob Unit ID neutralization
    for idx, line in enumerate(lines):
        cm = CONST_STRING_RE.match(line.rstrip("\r\n"))
        if not cm:
            continue
        prefix, val, suffix = cm.group(1), cm.group(2), cm.group(3)
        if "schemas" in val:
            continue
        new_val = val
        if "http://" in new_val or "https://" in new_val:
            for pat in http_pats:
                if pat in new_val:
                    new_val = corrupt_all_occurrences(new_val, pat)
        for pat in all_pats:
            if pat in new_val:
                new_val = corrupt_all_occurrences(new_val, pat)
        if new_val != val:
            stats["strings_corrupted"] += 1
            if verbose:
                logs.append(f"  [smali:str] {rel_smali}:{idx + 1} corrupted ad string")

        unit_val, unit_count = ADMOB_UNIT_ID_RE.subn(ADMOB_ZERO_UNIT, new_val)
        if unit_count > 0:
            new_val = unit_val
            stats["ad_unit_ids_neutralized"] += unit_count
            if verbose:
                logs.append(f"  [smali:unit] {rel_smali}:{idx + 1} neutralized AdMob unit ID")

        if new_val != val:
            nl = "\n" if line.endswith("\n") else ""
            lines[idx] = f"{prefix}{new_val}{suffix}{nl}"

    # Pass 3: AdMob refresh branch inversion (bounded within same method, idempotent)
    if has_refresh_anchor:
        for idx, line in enumerate(lines):
            if "Ad is not visible. Not refreshing ad." in line:
                for back in range(idx - 1, max(-1, idx - 30), -1):
                    if lines[back].startswith(".method "):
                        break
                    if "# patched:refresh-branch" in lines[back]:
                        break
                    bm = re.match(r"^(\s*)if-eqz\s+[vp]\d+,\s*(:cond_\w+)\s*$", lines[back])
                    if bm:
                        lines[back] = f"{bm.group(1)}goto {bm.group(2)} # patched:refresh-branch\n"
                        stats["refresh_branch_inverted"] += 1
                        if verbose:
                            logs.append(f"  [smali:branch] {rel_smali}:{back + 1} inverted AdMob refresh check")
                        break

    # Pass 4: Targeted ad-SDK offline patch (const/16, strictly adjacent move-result-object, idempotent)
    if has_offline_anchor:
        idx = 0
        while idx < len(lines) - 1:
            if "Landroid/net/ConnectivityManager;->getActiveNetworkInfo()Landroid/net/NetworkInfo;" in lines[idx]:
                for fwd in range(idx + 1, min(len(lines), idx + 8)):
                    stripped = lines[fwd].strip()
                    if not stripped or stripped.startswith("#") or stripped.startswith(".line "):
                        continue
                    mm = re.match(r"^(\s*)move-result-object\s+([vp]\d+)\s*$", lines[fwd])
                    if mm:
                        lines[fwd] = f"{mm.group(1)}const/16 {mm.group(2)}, 0x0 # patched:offline\n"
                        stats["offline_patched"] += 1
                        if verbose:
                            logs.append(f"  [smali:offline] {rel_smali}:{fwd + 1} forced getActiveNetworkInfo -> null")
                    break
            idx += 1

    updated = "".join(lines)
    if updated != original and not dry_run:
        atomic_write_text(smali_path, updated)
    return stats, logs


def parse_stub_specs(specs: list[str]) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for spec in specs:
        if ":" in spec:
            cls_part, m_part = spec.split(":", 1)
            parsed.append((cls_part.strip(), m_part.strip()))
        else:
            parsed.append((spec.strip(), "*"))
    return parsed


def _patch_batch(
    batch: list[tuple[str, str]],
    patterns: dict,
    extra_urls: list[str],
    parsed_stubs: list[tuple[str, str]],
    dry_run: bool,
    verbose: bool,
) -> tuple[dict, list[str], list[str]]:
    totals = {
        "files_modified": 0,
        "strings_corrupted": 0,
        "ad_unit_ids_neutralized": 0,
        "methods_stubbed": 0,
        "offline_patched": 0,
        "refresh_branch_inverted": 0,
    }
    all_logs: list[str] = []
    errors: list[str] = []
    for fpath_str, rel in batch:
        try:
            fstats, logs = patch_smali_file(
                Path(fpath_str), rel, patterns, extra_urls, parsed_stubs, dry_run, verbose
            )
            if any(fstats.values()):
                totals["files_modified"] += 1
                for k, v in fstats.items():
                    totals[k] += v
            if logs:
                all_logs.extend(logs)
        except Exception as exc:
            errors.append(f"{rel}: {exc}")
    return totals, all_logs, errors


def patch_apk_dir(
    apk_dir: Path,
    patterns: dict,
    dry_run: bool = False,
    verbose: bool = False,
    extra_urls: list[str] | None = None,
    extra_stubs: list[str] | None = None,
    extra_components: list[str] | None = None,
    jobs: int | None = None,
) -> dict:
    extra_urls = extra_urls or []
    extra_components = extra_components or []
    parsed_stubs = parse_stub_specs(extra_stubs or [])
    workers = max(1, jobs or os.cpu_count() or 4)

    manifest_stats = patch_manifest(apk_dir, patterns, extra_components, dry_run, verbose)
    layout_stats = patch_layouts(apk_dir, patterns, dry_run, verbose)
    res_stats = patch_res_values(apk_dir, dry_run, verbose)

    smali_files: list[tuple[str, str]] = []
    for smali_root in sorted(apk_dir.glob("smali*")):
        if not smali_root.is_dir():
            continue
        for root, _, files in os.walk(smali_root):
            for fname in files:
                if fname.endswith(".smali"):
                    fpath = Path(root) / fname
                    smali_files.append((str(fpath), fpath.relative_to(smali_root).as_posix()))

    smali_totals = {
        "files_modified": 0,
        "strings_corrupted": 0,
        "ad_unit_ids_neutralized": 0,
        "methods_stubbed": 0,
        "offline_patched": 0,
        "refresh_branch_inverted": 0,
    }
    errors: list[str] = []

    if workers == 1 or len(smali_files) < 200:
        totals, logs, errs = _patch_batch(
            smali_files, patterns, extra_urls, parsed_stubs, dry_run, verbose
        )
        smali_totals = totals
        errors.extend(errs)
        for line in logs:
            print(line)
    else:
        chunk_size = max(1, (len(smali_files) + workers - 1) // workers)
        batches = [
            smali_files[i : i + chunk_size] for i in range(0, len(smali_files), chunk_size)
        ]
        try:
            pool_cls = concurrent.futures.ProcessPoolExecutor
            with pool_cls(max_workers=workers) as pool:
                futs = [
                    pool.submit(
                        _patch_batch,
                        batch,
                        patterns,
                        extra_urls,
                        parsed_stubs,
                        dry_run,
                        verbose,
                    )
                    for batch in batches
                ]
                for fut in concurrent.futures.as_completed(futs):
                    totals, logs, errs = fut.result()
                    for k, v in totals.items():
                        smali_totals[k] += v
                    errors.extend(errs)
                    for line in logs:
                        print(line)
        except (PermissionError, OSError):
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [
                    pool.submit(
                        _patch_batch,
                        batch,
                        patterns,
                        extra_urls,
                        parsed_stubs,
                        dry_run,
                        verbose,
                    )
                    for batch in batches
                ]
                for fut in concurrent.futures.as_completed(futs):
                    totals, logs, errs = fut.result()
                    for k, v in totals.items():
                        smali_totals[k] += v
                    errors.extend(errs)
                    for line in logs:
                        print(line)

    if errors:
        raise RuntimeError(
            f"Patching encountered {len(errors)} file error(s): " + "; ".join(errors[:5])
        )

    return {
        "apk_dir": str(apk_dir),
        "dry_run": dry_run,
        "workers": workers,
        "manifest": manifest_stats,
        "layouts": layout_stats,
        "resources": res_stats,
        "smali": smali_totals,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Remove ads from an apktool-decompiled APK directory."
    )
    parser.add_argument("apk_dir", type=Path, help="Path to apktool-decompiled directory")
    parser.add_argument("--patterns", type=Path, default=DEFAULT_PATTERNS, help="Path to ad-patterns.json")
    parser.add_argument("--extra-url", action="append", default=[], help="Additional ad domain/URL substring to corrupt")
    parser.add_argument(
        "--stub-method",
        action="append",
        default=[],
        help="Additional smali method to stub as ClassSubstring:methodName (or ClassSubstring:*)",
    )
    parser.add_argument(
        "--disable-component",
        action="append",
        default=[],
        help="Additional manifest component substring to disable",
    )
    parser.add_argument("-j", "--jobs", type=int, default=None, help="Parallel worker count (default: all CPUs)")
    parser.add_argument("--dry-run", action="store_true", help="Report changes without modifying files")
    parser.add_argument("--verbose", action="store_true", help="Print every individual patch action")
    parser.add_argument("--json", action="store_true", help="Output JSON summary")
    args = parser.parse_args()

    if not args.apk_dir.is_dir() or not (args.apk_dir / "apktool.yml").exists():
        print(f"Error: not a valid apktool directory (missing apktool.yml): {args.apk_dir}", file=sys.stderr)
        return 2

    patterns = load_patterns(args.patterns)
    result = patch_apk_dir(
        args.apk_dir,
        patterns,
        dry_run=args.dry_run,
        verbose=args.verbose,
        extra_urls=args.extra_url,
        extra_stubs=args.stub_method,
        extra_components=args.disable_component,
        jobs=args.jobs,
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        mode = "DRY RUN" if args.dry_run else "APPLIED"
        print(f"[{mode}] Patched {args.apk_dir} (workers: {result['workers']})")
        print(f"  Manifest components disabled:  {result['manifest']['components_disabled']}")
        print(f"  AD_ID permissions removed:     {result['manifest']['ad_id_permission_removed']}")
        print(f"  Layout ad views collapsed:     {result['layouts']['ad_views_collapsed']} ({result['layouts']['layouts_modified']} files)")
        print(f"  Resource AdMob unit IDs zeroed:{result['resources']['ad_unit_ids_neutralized']} ({result['resources']['value_files_modified']} files)")
        print(f"  Smali files modified:          {result['smali']['files_modified']}")
        print(f"  Smali ad strings corrupted:    {result['smali']['strings_corrupted']}")
        print(f"  Smali AdMob unit IDs zeroed:   {result['smali']['ad_unit_ids_neutralized']}")
        print(f"  Smali ad methods stubbed:      {result['smali']['methods_stubbed']}")
        print(f"  AdMob refresh branches fixed:  {result['smali']['refresh_branch_inverted']}")
        print(f"  Ad-SDK offline patches:        {result['smali']['offline_patched']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
