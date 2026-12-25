"""Bounded APK manifest metadata using the optional Apache-2.0 AXML reader."""
from __future__ import annotations
import re
import zipfile
from pathlib import Path

from .metadata import classify_binary

NS = "{http://schemas.android.com/apk/res/android}"
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+\Z")
_CLASS = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*\Z")


def _bool(val, default):
    if val is None:
        return default
    if val in ("true", "false"):
        return val == "true"
    raise ValueError("manifest has unresolved/nonliteral boolean attribute")


def _api(value, default):
    if value is None:
        return default
    if not re.fullmatch(r"[0-9]{1,3}", value) or not 1 <= int(value) <= 999:
        raise ValueError("manifest Android SDK is not a literal API level")
    return int(value)


def manifest_fields(root):
    if root is None or root.tag != "manifest":
        raise ValueError("missing decoded manifest")
    package = root.get("package", "")
    if not _NAME.fullmatch(package):
        raise ValueError("invalid Android package identifier")
    sdk = root.findall("uses-sdk")
    if len(sdk) > 1:
        raise ValueError("ambiguous Android SDK declarations")
    sdk = sdk[0] if sdk else None
    minimum = _api(sdk.get(NS + "minSdkVersion") if sdk is not None else None, 1)
    target = _api(sdk.get(NS + "targetSdkVersion") if sdk is not None else None, minimum)
    maximum = _api(sdk.get(NS + "maxSdkVersion") if sdk is not None else None, None)
    if maximum is not None and maximum < minimum:
        raise ValueError("invalid maximum SDK")
    app = root.findall("application")
    if len(app) != 1:
        raise ValueError("APK needs exactly one application declaration")
    app = app[0]
    split = bool(root.get("split") or root.get("configForSplit") or
                 root.get(NS + "configForSplit") or root.findall("uses-split") or
                 root.get(NS + "requiredSplitTypes") or root.get(NS + "splitTypes") or
                 _bool(root.get(NS + "isFeatureSplit"), False) or
                 _bool(root.get(NS + "isSplitRequired"), False) or
                 _bool(app.get(NS + "isSplitRequired"), False))
    for meta in app.findall("meta-data"):
        if meta.get(NS + "name") in ("com.android.vending.splits.required",):
            split |= _bool(meta.get(NS + "value"), True)
    features = []
    for node in root.findall("uses-feature"):
        if _bool(node.get(NS + "required"), True):
            name = node.get(NS + "name")
            if not name:
                name = "gles:" + node.get(NS + "glEsVersion", "unknown")
            version = node.get(NS + "version")
            features.append(name if version is None else f"{name}@{version}")
    libs = []
    for tag in ("uses-library", "uses-native-library", "uses-static-library", "uses-sdk-library"):
        for node in app.findall(tag):
            if _bool(node.get(NS + "required"), True):
                name = node.get(NS + "name")
                if not name:
                    raise ValueError("required library has no literal name")
                libs.append(tag + ":" + name)
    launchers = []
    if _bool(app.get(NS + "enabled"), True):
        for tag in ("activity", "activity-alias"):
            for node in app.findall(tag):
                if not _bool(node.get(NS + "enabled"), True):
                    continue
                for intent in node.findall("intent-filter"):
                    actions = {a.get(NS + "name") for a in intent.findall("action")}
                    categories = {a.get(NS + "name") for a in intent.findall("category")}
                    if "android.intent.action.MAIN" not in actions or "android.intent.category.LAUNCHER" not in categories:
                        continue
                    if not _bool(node.get(NS + "exported"), target < 31):
                        continue
                    name = node.get(NS + "name", "")
                    name = package + name if name.startswith(".") else package + "." + name if "." not in name else name
                    if not _CLASS.fullmatch(name):
                        raise ValueError("invalid launcher activity name")
                    launchers.append(name)
    return dict(package=package, min_sdk=minimum, target_sdk=target, max_sdk=maximum,
                requires_splits=split,
                required_features=sorted(set(features)), required_libraries=sorted(set(libs)),
                launchers=sorted(set(launchers)), test_only=_bool(app.get(NS + "testOnly"), False),
                source="pyaxmlparser 0.3.31 (binary manifest; not signature verification)")


def read_manifest(path: Path):
    if classify_binary(path).format != "APK":
        raise ValueError("input is not an APK")
    try:
        from pyaxmlparser.axmlprinter import AXMLPrinter
    except ImportError as exc:
        raise ValueError('APK manifest parser unavailable; install with pip install -e ".[android]" (pyaxmlparser)') from exc
    with zipfile.ZipFile(path) as z:
        entry = z.getinfo("AndroidManifest.xml")
        if not 8 <= entry.file_size <= 1024 * 1024:
            raise ValueError("APK manifest exceeds supported bounds")
        raw = z.read(entry)
    if len(raw) != entry.file_size or raw[:4] != b"\x03\x00\x08\x00":
        raise ValueError("not a bounded Android binary XML manifest")
    try:
        parsed = AXMLPrinter(raw)
        if not parsed.is_valid() or parsed.is_packed():
            raise ValueError("malformed/packed binary Android manifest")
        return manifest_fields(parsed.get_xml_obj())
    except Exception as exc:
        raise ValueError(f"APK manifest decoding failed: {exc}") from exc
