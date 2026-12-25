"""Owner-private Wine prefix lifecycle; no guest execution during planning."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time

VERSION = "wine-prefix-v2"
KNOWN_BUNDLE = "wine-dxvk-9.0-2.6.2"
PINNED = {
    "provenance.json": "798fd444af88b54db3229eb0d0da153c9979ef61f2eee640a61210244113e8b1",
    "local/usr/lib/wine/wine64": "f86e46a5fe46e92783ac42fcf03a84f0287c2fbc7d620a5521b3341b1a032e03",
    "local/usr/lib/wine/wineserver64": "12724785ddf920bc84430257a1038a8cd5ab4a2a6d9529ac5117aad7047b8803",
    "local/usr/x86_64-w64-mingw32/lib/zlib1.dll": "f66de1d6324848c68bb45a808882e396cee910b0c561e848bee9ed26558a3a50",
    "local/usr/bin/vulkaninfo": "f850851cd176c646851f42287902d5ee737849f275c1a64cb319b4985bdfbb4c",
    "dxvk-2.6.2.tar.gz": "17761876556afd55736cb895d184f5a1c55d43350f1b1e3b129f8d28706d7992",
}


def sha256(path):
    with Path(path).open("rb") as stream:
        h = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
        return h.hexdigest()


def canonical_file(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise ValueError("expected regular runtime/application file")
    return path


def owner_dir(path, *, create=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError(f"Wine managed directory must be owner-controlled (not a symlink): {path}")
    return path


def managed_wine_runtime():
    """Recognize only the separately verified, specifically pinned durable bundle.

    This does not install a general Wine/DXVK runtime or establish full host
    dependency closure. Do not run the old temporary-only launcher wrapper.
    """
    root = Path.home().resolve() / ".chimera" / "runtimes" / KNOWN_BUNDLE
    if not root.exists() and not root.is_symlink():
        return None
    for parent in (root.parent.parent, root.parent, root):
        owner_dir(parent)
    files = {}
    for rel, pin in PINNED.items():
        path = root / rel
        canonical = canonical_file(path)
        if canonical != path or not canonical.is_relative_to(root) or sha256(canonical) != pin:
            raise ValueError(f"verified Wine bundle integrity mismatch: {rel}")
        files[rel] = {"path": str(canonical), "sha256": pin}
    # The official distro script was deliberately relocated to the private
    # wineserver64; validate that exact, narrowly generated script too.
    server_wrapper = root / "local/usr/lib/wine/wineserver"
    expected = ("#!/bin/sh -e\nexec \"" +
                str(root / "local/usr/lib/wine/wineserver64") + "\" -p0 \"$@\"\n").encode()
    if canonical_file(server_wrapper) != server_wrapper or server_wrapper.read_bytes() != expected:
        raise ValueError("verified private wineserver relocation mismatch")
    files["local/usr/lib/wine/wineserver"] = {
        "path": str(server_wrapper), "sha256": hashlib.sha256(expected).hexdigest()}
    library_dir = root / "local/usr/lib/x86_64-linux-gnu"
    if not library_dir.is_dir() or library_dir.resolve() != library_dir:
        raise ValueError("missing private Wine library directory")
    loader = root / "local/usr/lib/wine/wine64"
    server = root / "local/usr/lib/wine/wineserver64"
    if not os.access(loader, os.X_OK) or not os.access(server, os.X_OK):
        raise ValueError("private Wine loader/server must be executable")
    return {
        "root": str(root), "version": "9.0~repack-4build3+dxvk-2.6.2",
        "loader": str(loader), "server": str(server),
        "zlib": str(root / "local/usr/x86_64-w64-mingw32/lib/zlib1.dll"),
        "vulkaninfo": str(root / "local/usr/bin/vulkaninfo"),
        "dxvk_archive": str(root / "dxvk-2.6.2.tar.gz"),
        "files": files,
        "child_env_overrides": {
            "LD_LIBRARY_PATH": str(library_dir),
            "PATH": str(root / "local/usr/lib/wine") + ":" +
                    str(root / "local/usr/bin") + ":/usr/local/bin:/usr/bin:/bin",
        },
    }


def app_identity(plan):
    """Identity includes app bytes, local DLLs, cwd, winearch and runtime version/pins."""
    app = canonical_file(plan.get("app_path") or plan["command"][1])
    winearch = plan.get("winearch", "win64")
    if winearch not in ("win64", "win32"):
        raise ValueError("unsupported Wine prefix architecture")
    cwd = Path(plan["cwd"]).resolve(strict=True)
    dependencies = []
    dirs = tuple(dict.fromkeys((app.parent, cwd)))
    for directory in dirs:
        entries = sorted(directory.iterdir(), key=lambda p: p.name.casefold())
        if len(entries) > 16384:
            raise ValueError("Wine application directory exceeds dependency scan bound")
        dlls = [p for p in entries if p.suffix.lower() == ".dll"]
        if len(dlls) > 512:
            raise ValueError("too many app-local DLLs for a bounded prefix identity")
        for dll in dlls:
            if dll.is_symlink() or not dll.is_file():
                raise ValueError("Wine application DLL must be a regular non-symlink file")
            dependencies.append({"path": str(dll), "sha256": sha256(dll)})
    tools = {}
    for name in ("wine", "wineserver"):
        p = canonical_file(plan["tools"][name])
        tools[name] = {"path": str(p), "sha256": sha256(p)}
    managed = plan.get("managed_runtime")
    if managed is not None:
        # Detect any changes in pinned critical runtime files after plan.
        check = managed_wine_runtime()
        if check != managed:
            raise ValueError("managed Wine runtime changed after planning")
    translator = None
    if plan.get("translator"):
        tpath = canonical_file(plan["translator"]["path"])
        digest = sha256(tpath)
        if plan["translator"].get("sha256") and digest != plan["translator"]["sha256"]:
            raise ValueError("Wine CPU translator digest changed after planning")
        translator = {"path": str(tpath), "sha256": digest,
                      "name": plan["translator"].get("name", "external")}
    identity = {"schema": VERSION, "app": {"path": str(app), "sha256": sha256(app)},
                "winearch": winearch,
                "wow64_mode": plan.get("wow64_mode"),
                "cwd": str(cwd), "app_local_dlls": dependencies, "runtime": tools,
                "runtime_version": managed["version"] if managed else "external-loader-bytes",
                "runtime_pins": managed["files"] if managed else None,
                "translator": translator,
                "bridge": plan.get("d3d_bridge"),
                "vkd3d_bridge": plan.get("vkd3d_bridge"),
                "scope": "app-local DLL content fingerprints; not full dynamic dependencies or sandbox"}
    key = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"key": key, "identity": identity}


def _state_record(identity, status):
    return {"identity": identity, "status": status,
            "winearch": identity.get("winearch", "win64")}


def atom_state(path, value):
    if path.exists() or path.is_symlink():
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
            raise ValueError("invalid Wine prefix metadata")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     prefix=".state-", delete=False) as out:
        tmp = Path(out.name)
        json.dump(value, out, indent=2, sort_keys=True)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def validate_registry(prefix):
    for name in ("system.reg", "user.reg"):
        path = prefix / name
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise ValueError("Wine prefix contains invalid registry files")


@dataclass
class Prefix:
    path: Path
    identity: dict
    state: Path
    cold: bool

    def mark_ready(self):
        validate_registry(self.path)
        atom_state(self.state, _state_record(self.identity, "ready"))
        self.cold = False

    def invalidate(self):
        atom_state(self.state, _state_record(self.identity, "needs_recovery"))


def _fresh(base, identity):
    holder = tempfile.TemporaryDirectory(prefix="fresh-", dir=base)
    path = Path(holder.name) / "prefix"
    owner_dir(path, create=True)
    state = path.parent / "state.json"
    atom_state(state, _state_record(identity, "initializing"))
    return holder, Prefix(path, identity, state, True)


def _persistent(base, identity):
    holder = base / identity["key"]
    state = holder / "state.json"
    prefix = holder / "prefix"
    if not holder.exists() and not holder.is_symlink():
        owner_dir(holder, create=True)
        owner_dir(prefix, create=True)
        atom_state(state, _state_record(identity, "initializing"))
        return Prefix(prefix, identity, state, True)
    owner_dir(holder)
    owner_dir(prefix)
    st = state.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022 or st.st_size > 2*1024*1024:
        raise ValueError("invalid Wine prefix metadata")
    record = json.loads(state.read_bytes())
    if record.get("identity") != identity or record.get("status") != "ready":
        raise ValueError("persistent Wine prefix is incomplete or mismatched; use --fresh-prefix (existing state preserved)")
    validate_registry(prefix)
    return Prefix(prefix, identity, state, False)


@contextmanager
def prefix_session(plan, deadline, *, fresh=False):
    import fcntl

    identity = app_identity(plan)
    if plan.get("wine_identity") is not None and plan["wine_identity"] != identity:
        raise ValueError("Wine application/runtime identity changed before execution")
    home = Path.home().resolve(strict=True)
    base = owner_dir(owner_dir(home / ".chimera", create=True) / "prefixes", create=True)
    # D3D stages prefix-local DLLs and logs; isolate each bridge run until repeat
    # staging has explicit reuse semantics. Plain Wine gets durable reuse.
    if fresh or plan.get("d3d_bridge") or plan.get("vkd3d_bridge"):
        holder, session = _fresh(base, identity)
        with holder:
            yield session
        return
    lockpath = base / (identity["key"] + ".lock")
    fd = os.open(lockpath, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("invalid Wine prefix lock")
        while True:
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(["Wine prefix lock"], 0)
            try:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.05)
        yield _persistent(base, identity)


def seed_zlib(prefix, managed):
    """Only for a fresh pinned private runtime, never edit an existing prefix."""
    if managed is None:
        return
    drive = prefix / "drive_c"
    if drive.exists() or drive.is_symlink():
        raise ValueError("refusing to seed an existing Wine C: drive")
    dest = drive / "windows/system32/zlib1.dll"
    dest.parent.mkdir(parents=True, mode=0o700)
    source = Path(managed["zlib"])
    pin = PINNED["local/usr/x86_64-w64-mingw32/lib/zlib1.dll"]
    if sha256(source) != pin:
        raise ValueError("private Wine zlib pin mismatch")
    with source.open("rb") as src, dest.open("xb") as out:
        shutil.copyfileobj(src, out)
    if sha256(dest) != pin:
        raise ValueError("Wine zlib seed copy mismatch")
