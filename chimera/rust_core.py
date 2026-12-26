"""Optional Rust inspection backend (Phase 3).

The compiled extension module ``chimera._chimera_rust`` is optional: when it
is not installed every default inspection continues to use the pure-Python
inspector.  Set ``CHIMERA_INSPECT_BACKEND`` to ``auto`` (default), ``python``
or ``rust`` to choose explicitly.

Security rule: once the Rust core has accepted an inspection, a Rust
rejection is raised as :class:`chimera.metadata.MetadataError` and is *never*
silently retried on the Python path.  Explicit ``rust`` selection fails with
:class:`RustCoreUnavailable` if the extension is missing.
"""
from __future__ import annotations

from dataclasses import fields, replace
import json
import os
from pathlib import Path
from typing import Any

from .metadata import MetadataError

INSPECTION_BACKEND_ENV = "CHIMERA_INSPECT_BACKEND"
BACKEND_CHOICES = ("auto", "python", "rust")
ENGINE_NAME = "chimera-rust-core"

_TARGET_TUPLE_FIELDS = (
    "architectures",
    "dependencies",
    "graphics_apis",
    "native_abis",
    "platforms",
    "warnings",
)
_DETAIL_TUPLE_FIELDS = ("native_libraries_from_filenames", "dex_filenames", "known_native_abis")
_SLICE_TUPLE_FIELDS = ("platforms", "dependencies")
_WASM_TUPLE_FIELDS = ("imports", "exports", "sections")


class RustCoreUnavailable(RuntimeError):
    """Raised when the Rust backend is explicitly requested but not installed."""


class RustCoreError(RuntimeError):
    """Raised for an invalid or broken Rust extension response, never for a
    normal inspection rejection (which raises ``MetadataError``)."""


def load_extension():
    """Return the compiled extension module, or ``None`` when not installed."""
    try:
        from . import _chimera_rust
    except ImportError:
        return None
    return _chimera_rust


def rust_available() -> bool:
    """Whether the optional compiled inspection backend can be imported."""
    return load_extension() is not None


def resolve_backend(requested: str | None = None) -> str:
    """Resolve ``requested`` / ``CHIMERA_INSPECT_BACKEND`` to ``rust`` or ``python``."""
    choice = requested if requested is not None else os.environ.get(INSPECTION_BACKEND_ENV, "auto")
    choice = str(choice).strip().lower() or "auto"
    if choice not in BACKEND_CHOICES:
        raise ValueError(
            f"{INSPECTION_BACKEND_ENV} must be one of {', '.join(BACKEND_CHOICES)}; got {choice!r}"
        )
    if choice == "python":
        return "python"
    if choice == "rust":
        if load_extension() is None:
            raise RustCoreUnavailable(
                "Rust inspection backend requested but the optional _chimera_rust extension is not installed"
            )
        return "rust"
    # auto: prefer Rust acceleration when it is importable, otherwise Python.
    return "rust" if load_extension() is not None else "python"


def _require_extension():
    module = load_extension()
    if module is None:
        raise RustCoreUnavailable(
            "Rust inspection backend is not installed (optional _chimera_rust extension missing)"
        )
    return module


def _decode_envelope(raw: Any) -> Any:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    if not isinstance(raw, str):
        raise RustCoreError(f"Rust extension returned {type(raw).__name__}, expected a JSON string")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RustCoreError(f"Rust extension returned invalid JSON: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("ok") not in (True, False):
        raise RustCoreError("Rust extension returned a malformed response envelope")
    if payload["ok"]:
        if "value" not in payload:
            raise RustCoreError("Rust extension response envelope has no value")
        return payload["value"]
    error = payload.get("error")
    if not isinstance(error, dict):
        raise RustCoreError("Rust extension error envelope is malformed")
    message = str(error.get("message") or "Rust inspection rejected the input")
    exc = MetadataError(message)
    # Structured error fields stay available for callers that need them; the
    # exception remains a MetadataError for backwards compatibility.
    exc.code = error.get("code")
    exc.detail = error.get("detail")
    raise exc


def _call(function: str, *args: Any) -> Any:
    module = _require_extension()
    target = getattr(module, function, None)
    if target is None:
        raise RustCoreError(f"Rust extension does not provide {function!r}")
    return _decode_envelope(target(*args))


def _tuple(value: Any, field: str) -> tuple | None:
    if value is None:
        return None
    if not isinstance(value, (list, tuple)):
        raise RustCoreError(f"Rust TargetSpec field {field!r} is not a list")
    return tuple(value)


def _convert_details(raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise RustCoreError("Rust TargetSpec details is not an object")
    details = dict(raw)
    for key in _DETAIL_TUPLE_FIELDS:
        if details.get(key) is not None:
            details[key] = tuple(details[key])
    slices = details.get("slices")
    if slices is not None:
        converted_slices = []
        for item in slices:
            if not isinstance(item, dict):
                raise RustCoreError("Rust Mach-O slice is not an object")
            slice_item = dict(item)
            for key in _SLICE_TUPLE_FIELDS:
                if slice_item.get(key) is not None:
                    slice_item[key] = tuple(slice_item[key])
            converted_slices.append(slice_item)
        details["slices"] = converted_slices
    wasm = details.get("wasm")
    if isinstance(wasm, dict):
        wasm_item = dict(wasm)
        for key in _WASM_TUPLE_FIELDS:
            if wasm_item.get(key) is not None:
                wasm_item[key] = tuple(wasm_item[key])
        details["slices"] = converted_slices
        details["wasm"] = wasm_item
    return details


def target_spec_from_json(value: Any):
    """Convert a Rust ``TargetSpec`` JSON value to the Python dataclass."""
    from .artifact_inspection import TargetSpec

    if not isinstance(value, dict):
        raise RustCoreError("Rust TargetSpec response is not an object")
    known = {field.name for field in fields(TargetSpec)} - {
        "inspection_backend",
        "inspection_engine",
    }
    unknown = set(value) - known
    if unknown:
        raise RustCoreError(f"Rust TargetSpec has unexpected fields: {', '.join(sorted(unknown))}")
    missing = {"format", "architectures", "abi", "kind"} - set(value)
    if missing:
        raise RustCoreError(f"Rust TargetSpec is missing fields: {', '.join(sorted(missing))}")
    payload = {key: value[key] for key in value if key != "details"}
    for key in _TARGET_TUPLE_FIELDS:
        if key in payload:
            payload[key] = _tuple(payload[key], key)
    payload["details"] = _convert_details(value.get("details", {}))
    try:
        spec = TargetSpec(**payload)
    except TypeError as exc:
        raise RustCoreError(f"Rust TargetSpec could not be converted: {exc}") from exc
    return replace(spec, inspection_backend="rust", inspection_engine=ENGINE_NAME)


def inspect_bytes(data: bytes, *, max_input_bytes: int | None = None):
    """Inspect an in-memory image using the Rust core (never executes it)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    return target_spec_from_json(_call("inspect_bytes_json", bytes(data), max_input_bytes))


def inspect_path(path: str | os.PathLike[str], *, max_input_bytes: int | None = None):
    """Inspect a regular file with the Rust core (never executes it)."""
    text = os.fsdecode(os.fspath(path))
    return target_spec_from_json(_call("inspect_path_json", text, max_input_bytes))


def core_info() -> dict:
    """Version and engine identity reported by the Rust extension."""
    value = _call("core_info_json")
    if not isinstance(value, dict):
        raise RustCoreError("Rust core_info response is not an object")
    return value


def host_capabilities() -> dict:
    """Host capabilities as seen by the compiled Rust core."""
    value = _call("host_capabilities_json")
    if not isinstance(value, dict):
        raise RustCoreError("Rust host_capabilities response is not an object")
    return value


def compatibility_statuses() -> tuple[str, ...]:
    """The compatibility labels shared with the Python mesh registry."""
    value = _call("compatibility_statuses_json")
    if not isinstance(value, list):
        raise RustCoreError("Rust compatibility_statuses response is not a list")
    return tuple(value)


def rank_candidates(host: dict, target: Any, candidates: list[dict]) -> dict:
    """Pure ranking over typed models; never launches a runtime."""
    target_json = target.to_dict() if hasattr(target, "to_dict") else target
    value = _call(
        "rank_candidates_json",
        json.dumps(host),
        json.dumps(target_json),
        json.dumps(candidates),
    )
    if not isinstance(value, dict):
        raise RustCoreError("Rust rank_candidates response is not an object")
    return value
