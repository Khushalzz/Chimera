"""Deterministic model of the minimal Win32 API subset admitted by Chimera v2.

Only the functions listed in ``MODELED_FUNCTIONS`` may be imported by a guest
PE image.  Every other import (by name or ordinal) is refused with an explicit
reason.  Stub addresses are synthetic guest integers assigned deterministically
from a fixed table; no host API is called and no host pointer is ever created.

The pure helpers here are independently testable without loading a PE.  The
IR-level expansion that implements these functions lives in ``win32_abi``.
"""
from __future__ import annotations
from dataclasses import dataclass

# Synthetic guest stub region for bound IAT slots.  Chosen below the typical
# PE ImageBase (0x140000000), the synthetic stack (0x7fffffff0000) and the
# virtual Linux arena (0x600000000000), and never mapped as a segment.
STUB_BASE = 0x0000_0000_7000_0000
STUB_STRIDE = 0x10

# Win32 STD_* constants as DWORD bit patterns (the caller passes -10/-11/-12).
STD_INPUT_HANDLE = 0xFFFFFFF6   # (DWORD)-10
STD_OUTPUT_HANDLE = 0xFFFFFFF5  # (DWORD)-11
STD_ERROR_HANDLE = 0xFFFFFFF4   # (DWORD)-12

# Synthetic HANDLE values returned by the modeled GetStdHandle.
HANDLE_STDIN = 0x0000_0000_0000_1000
HANDLE_STDOUT = 0x0000_0000_0000_1001
HANDLE_STDERR = 0x0000_0000_0000_1002
INVALID_HANDLE_VALUE = 0xFFFF_FFFF_FFFF_FFFF

# Modeled byte-stream descriptors exposed by the guest IR write shim.
STREAM_FD = {HANDLE_STDOUT: 1, HANDLE_STDERR: 2}
STREAM_NAME = {HANDLE_STDIN: 'stdin', HANDLE_STDOUT: 'stdout', HANDLE_STDERR: 'stderr'}

MAX_DLL_NAME = 128
MAX_FUNC_NAME = 128
MAX_IMPORT_THUNKS = 256


class UnmodeledImportError(ValueError):
    """The PE imports a Win32 function that this model refuses to bind."""


@dataclass(frozen=True)
class Win32Function:
    dll: str
    name: str
    n_args: int
    noreturn: bool
    description: str


# Sorted by (dll, name) so stub addresses are stable across images.
MODELED_FUNCTIONS = (
    Win32Function('kernel32.dll', 'ExitProcess', 1, True,
                  'terminate guest with RCX exit status'),
    Win32Function('kernel32.dll', 'GetStdHandle', 1, False,
                  'map STD_INPUT/OUTPUT/ERROR_HANDLE DWORD to a synthetic handle'),
    Win32Function('kernel32.dll', 'ReadFile', 5, False,
                  'bounded synchronous read from modeled stdin; no overlapped I/O'),
    Win32Function('kernel32.dll', 'WriteFile', 5, False,
                  'bounded write of guest buffer to modeled stdout/stderr'),
    Win32Function('kernel32.dll', 'lstrlenA', 1, False,
                  'NUL-terminated byte length of a guest string'),
)

_BY_KEY = {(fn.dll.lower(), fn.name): (index, fn) for index, fn in enumerate(MODELED_FUNCTIONS)}
_BY_STUB = {STUB_BASE + STUB_STRIDE * index: fn for index, fn in enumerate(MODELED_FUNCTIONS)}


def stub_range() -> tuple[int, int]:
    """Half-open synthetic stub address range."""
    return STUB_BASE, STUB_BASE + STUB_STRIDE * len(MODELED_FUNCTIONS)


def resolve_stub(dll: str, name: str | None, ordinal: int | None = None) -> int:
    """Return the deterministic synthetic stub address for a modeled import.

    Ordinal imports are never modeled and are rejected explicitly.
    """
    if type(dll) is not str or not dll:
        raise UnmodeledImportError('invalid import DLL name')
    if ordinal is not None or name is None:
        raise UnmodeledImportError(f'unmodeled ordinal Win32 import {dll}#{ordinal}')
    if type(name) is not str or not name:
        raise UnmodeledImportError(f'invalid import function name from {dll}')
    entry = _BY_KEY.get((dll.lower(), name))
    if entry is None:
        raise UnmodeledImportError(f'unmodeled Win32 import {dll}!{name}')
    return STUB_BASE + STUB_STRIDE * entry[0]


def function_for_stub(stub: int) -> Win32Function | None:
    return _BY_STUB.get(stub)


def function_for(dll: str, name: str | None) -> Win32Function | None:
    if type(dll) is not str or type(name) is not str:
        return None
    entry = _BY_KEY.get((dll.lower(), name))
    return None if entry is None else entry[1]


def get_std_handle(nstd: int) -> int:
    """Modeled GetStdHandle: exact deterministic mapping of the three STD ids."""
    return {
        STD_INPUT_HANDLE: HANDLE_STDIN,
        STD_OUTPUT_HANDLE: HANDLE_STDOUT,
        STD_ERROR_HANDLE: HANDLE_STDERR,
    }.get(nstd & 0xffffffff, INVALID_HANDLE_VALUE)


def stream_fd_for_handle(handle: int) -> int | None:
    """Return the modeled output descriptor (1 stdout, 2 stderr) or None."""
    return STREAM_FD.get(handle)
