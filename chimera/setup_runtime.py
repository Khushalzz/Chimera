"""User-local, pinned Ubuntu Noble runtime provisioning (Linux x86_64).

No maintainer scripts, sudo, binfmt registration, package installation, or guest
execution. Offline signed archive metadata may be supplied from a vetted cache.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.request import urlopen

from .runner import elf_metadata

ARCH = {"aarch64": "arm64", "riscv64": "riscv64"}
KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
ARCHIVE = "https://archive.ubuntu.com/ubuntu"
PORTS = "https://ports.ubuntu.com/ubuntu-ports"
QEMU = ("qemu-user-static", "1:8.2.2+ds-0ubuntu1.20", "amd64", "universe", "e94a0792dcb65442162635e5c59edde797de30e883e3b6f41927cb9fcdd1dcb2")
VERSIONS = (
    ("libc6", "2.39-0ubuntu8.14"),
    ("libreadline8t64", "8.2-4build1"),
    ("libsqlite3-0", "3.45.1-1ubuntu2.12"),
    ("libtinfo6", "6.4+20240113-1ubuntu2.2"),
    ("readline-common", "8.2-4build1"),
    ("sqlite3", "3.45.1-1ubuntu2.12"),
    ("zlib1g", "1:1.3.dfsg-3.1ubuntu2.3"),
)
PINS = {
    "arm64": (
        "c19b04f568eb86e020b2f5e6726e4c6a28409855fbc0eacd9bdaa9e43be92c2c",
        "7f46b2f3ca588cd2f05d2cfb6844017309760b4201105cdfda4b339f9e6c69da",
        "65c165d66a50d2d3a8244b1ff041e99febee8ed1d59f0fa5c2f0583866db521d",
        "00570dce13bd89b31e4f433001fb0a55436e57a76370afbae6c5ac491b3dd3e9",
        "879bfd7f8a9bc4c0f7cdc777cdd8bc6de5f8c4a2ac80c060322a1b22f13504bb",
        "65240b2c0350fea97db4afcf862830f6424295042642c75c3535f051a50e5914",
        "84536bcf440cf0f988899b24b6c7df32cb9ff9f0dfa97d5e7efcc2dc088d15dc"),
    "riscv64": (
        "bf957ab95b5187cb73068638548ea9214ed7220cdebb9bf1067163f292aafbae",
        "a09ce9b84fac8d11d9cc69197b23adbc9eaa4dc984cffbd556c8290ec4146561",
        "85fa2ca3882484e85efcece4ac60d25f27e21b3a5bbee523d450e543c99a62b3",
        "89a499e7b6e16c638bcdff2a3900787cf5d678552b107cbfb141a54c1a44e3ef",
        "879bfd7f8a9bc4c0f7cdc777cdd8bc6de5f8c4a2ac80c060322a1b22f13504bb",
        "86278699fcaa3a1020d0dae92335c438cf73a48057cc8cf967a37d3d53890503",
        "e5f114ee8a2bcebf905f4514d8e096fe077a9c8183b40773b5e2af5e98c39587"),
}
SUITES = ("noble-updates", "noble")
HASH = re.compile(r"[a-f0-9]{64}\Z")
MAX_INDEX = 128 * 1024 * 1024
MAX_DEB = 512 * 1024 * 1024


def records(guest):
    arch = ARCH[guest]
    return [(n, v, "all" if n == "readline-common" else arch, "main", sha)
            for (n, v), sha in zip(VERSIONS, PINS[arch])]


def digest(path):
    with path.open("rb") as f:
        h = hashlib.sha256()
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
        return h.hexdigest()


def regular(path):
    return path.is_file() and not path.is_symlink()


def bounded_read(path, limit):
    if not regular(path) or path.stat().st_size > limit:
        raise ValueError(f"invalid or oversized file: {path}")
    return path.read_bytes()


def download(url, limit):
    # URLs originate exclusively from pinned official archive names and signed
    # package paths. Refuse redirects away from HTTPS/official mirrors.
    from urllib.parse import urlsplit
    with urlopen(url, timeout=40) as response:
        dest = urlsplit(response.geturl())
        if dest.scheme != "https" or dest.hostname not in ("archive.ubuntu.com", "ports.ubuntu.com"):
            raise ValueError("unapproved archive redirect")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversized archive download")
    return data


def unique_json(raw):
    def hook(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k}")
            out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=hook)


def atom_bytes(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".download-", delete=False) as out:
        name = Path(out.name)
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    try:
        os.replace(name, path)
    finally:
        name.unlink(missing_ok=True)


def atom_json(path, value):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     prefix=".metadata-", delete=False) as out:
        name = Path(out.name)
        json.dump(value, out, indent=2, sort_keys=True)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    try:
        os.replace(name, path)
    finally:
        name.unlink(missing_ok=True)


def local_dir(path):
    """Never operate on symlinked managed directories."""
    if path.is_symlink():
        raise ValueError(f"managed directory is a symlink: {path}")
    path.mkdir(mode=0o700, exist_ok=True)
    if not path.is_dir() or path.is_symlink():
        raise ValueError(f"invalid managed directory: {path}")
    return path


def parse_fields(stanza):
    fields = {}
    for line in stanza.splitlines():
        if not line or line[0].isspace():
            continue
        k, sep, v = line.partition(":")
        if sep:
            if k in fields:
                raise ValueError("duplicate package field")
            fields[k] = v.strip()
    return fields


def release_hash(text, relative, suite):
    fields = parse_fields(text)
    if fields.get("Origin") != "Ubuntu" or fields.get("Codename") != "noble" or fields.get("Suite") != suite:
        raise ValueError("signed Release does not identify the pinned Ubuntu Noble suite")
    section = False
    for line in text.splitlines():
        if line == "SHA256:":
            section = True
            continue
        if section:
            if not line.startswith(" "):
                break
            parts = line.split()
            if len(parts) == 3 and parts[2] == relative:
                if not HASH.fullmatch(parts[0]):
                    raise ValueError("invalid Release SHA256")
                return parts[0], int(parts[1])
    raise ValueError(f"signed Release lacks {relative}")


class Sources:
    def __init__(self, cache, metadata_dirs, package_dirs, offline, *, allow_rolling=False):
        self.cache = cache
        self.metadata_dirs = tuple(metadata_dirs)
        self.package_dirs = tuple(package_dirs)
        self.offline = offline
        self.allow_rolling = allow_rolling
        self.indexes = {}

    def index(self, base, suite, section, index_arch):
        key = (base, suite, section, index_arch)
        if key in self.indexes:
            return self.indexes[key]
        prefix = base.split("://")[1].replace("/", "_") + "_dists_" + suite
        relative = f"{section}/binary-{index_arch}/Packages"
        flat = relative.replace("/", "_")
        # Pair cached InRelease and Packages from the same metadata directory.
        pair = None
        for directory in (self.cache, *self.metadata_dirs):
            release = directory / (f"{prefix}_{flat}.InRelease" if directory == self.cache else f"{prefix}_InRelease")
            for ext in ("", ".lz4", ".xz", ".gz"):
                packages = directory / f"{prefix}_{flat}{ext}"
                if regular(release) and regular(packages):
                    pair = release, packages
                    break
            if pair:
                break
        if pair is None:
            if self.offline:
                raise FileNotFoundError(f"missing signed package index {prefix}_{flat}")
            # Cache publication afterwards; never trust unverified fetched bytes.
            release_bytes = download(f"{base}/dists/{suite}/InRelease", 2 * 1024 * 1024)
            package_bytes = download(f"{base}/dists/{suite}/{relative}.xz", MAX_INDEX)
            with tempfile.TemporaryDirectory(dir=self.cache) as td:
                rp, pp = Path(td) / "release", Path(td) / "packages.xz"
                rp.write_bytes(release_bytes)
                pp.write_bytes(package_bytes)
                data, proof = self.verify_index(rp, pp, relative, suite)
        else:
            data, proof = self.verify_index(*pair, relative, suite)
            release_bytes = bounded_read(pair[0], 2 * 1024 * 1024)
        # Persist a distinct verified Release/index pair for every suite/arch/section.
        cached_release = self.cache / f"{prefix}_{flat}.InRelease"
        cached_packages = self.cache / f"{prefix}_{flat}"
        if pair is None or pair[0] != cached_release or pair[1] != cached_packages:
            atom_bytes(cached_release, release_bytes)
            atom_bytes(cached_packages, data.encode("utf-8"))
        proof.update(release_cache=str(cached_release), packages_cache=str(cached_packages))
        result = (data, proof)
        self.indexes[key] = result
        return result

    def verify_index(self, release, packages, relative, suite):
        bounded_read(release, 2 * 1024 * 1024)
        if not KEYRING.is_file():
            raise ValueError("Ubuntu archive keyring missing; use trusted Ubuntu host provisioning")
        # gpgv emits only verified cleartext. System keyring, never a user-supplied key.
        checked = subprocess.run(["/usr/bin/gpgv", "--keyring", str(KEYRING),
                                  "--output", "-", str(release)], capture_output=True, timeout=30)
        if checked.returncode:
            raise ValueError(f"Ubuntu InRelease signature verification failed: {checked.stderr.decode(errors='replace')}")
        expected, expected_size = release_hash(checked.stdout.decode("utf-8"), relative, suite)
        if not 0 < expected_size <= MAX_INDEX or packages.stat().st_size > MAX_INDEX:
            raise ValueError("oversized signed index")
        # apt-helper handles the distro package-list compression formats.
        with subprocess.Popen(["/usr/lib/apt/apt-helper", "cat-file", str(packages)],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            data = proc.stdout.read(expected_size + 1)
            if len(data) > expected_size:
                proc.kill()
            proc.stdout.close()
            status = proc.wait(timeout=90)
        if status or len(data) != expected_size or hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("Packages index does not match signed SHA256/size")
        proof = {"suite": suite, "release_sha256": digest(release),
                 "packages_sha256": expected, "keyring": str(KEYRING)}
        return data.decode("utf-8"), proof

    def find(self, record, index_arch):
        name, version, arch, section, pinned = record
        base = ARCHIVE if index_arch == "amd64" else PORTS
        for suite in SUITES:
            try:
                data, proof = self.index(base, suite, section, index_arch)
            except FileNotFoundError:
                continue
            # A pinned version must be in cryptographically linked official metadata.
            for stanza in data.split("\n\n"):
                if not stanza.startswith("Package: " + name + "\n"):
                    continue
                fields = parse_fields(stanza)
                if fields.get("Architecture") != arch:
                    continue
                if self.allow_rolling:
                    pkg_sha = fields.get("SHA256", "")
                    if not HASH.fullmatch(pkg_sha):
                        raise ValueError(f"invalid signed package SHA256: {name}")
                    version = fields.get("Version", version)
                    pinned = pkg_sha
                else:
                    if fields.get("Version") != version:
                        continue
                    if fields.get("SHA256") != pinned:
                        raise ValueError(f"signed package SHA256 disagrees with pin: {name}")
                relative = fields.get("Filename", "")
                if not relative.startswith(f"pool/{section}/") or any(
                        x in ("", ".", "..") for x in relative.split("/")) or not re.fullmatch(r"[A-Za-z0-9_+./~%-]+", relative):
                    raise ValueError("invalid signed archive path")
                count = int(fields["Size"])
                if not 0 < count <= MAX_DEB:
                    raise ValueError("oversized package")
                return {**proof, "package": name, "version": version, "arch": arch,
                        "sha256": pinned, "size": count, "url": base + "/" + relative,
                        "license": "Ubuntu package copyright metadata retained in extracted payload"}
        raise ValueError(f"pinned signed package not found: {name}={version}:{arch}; provide the matching signed archive snapshot")

    def package(self, record, index_arch):
        proof = self.find(record, index_arch)
        pin = proof["sha256"]
        dest = self.cache / f"{pin}.deb"
        if dest.exists():
            if not regular(dest) or dest.stat().st_size != proof["size"] or digest(dest) != pin:
                raise ValueError("cached package integrity mismatch")
            return dest, proof
        # Only bounded explicitly supplied directories and filename prefixes.
        filename = proof["package"] + "_"
        for folder in self.package_dirs:
            for path in sorted(folder.glob(filename + "*.deb")):
                if regular(path) and path.stat().st_size == proof["size"] and digest(path) == pin:
                    with tempfile.NamedTemporaryFile(dir=self.cache, delete=False) as f:
                        tmp = Path(f.name)
                        with path.open("rb") as src:
                            shutil.copyfileobj(src, f)
                    if digest(tmp) != pin:
                        tmp.unlink(missing_ok=True)
                        raise ValueError("package changed during copy")
                    os.replace(tmp, dest)
                    return dest, proof
        if self.offline:
            raise FileNotFoundError(f"missing cached package {proof['package']}:{proof['arch']} sha256 {pin}")
        data = download(proof["url"], proof["size"])
        if len(data) != proof["size"] or hashlib.sha256(data).hexdigest() != pin:
            raise ValueError(f"downloaded package SHA256/size mismatch: {proof['package']}")
        with tempfile.NamedTemporaryFile(dir=self.cache, delete=False) as f:
            tmp = Path(f.name)
            f.write(data)
        os.replace(tmp, dest)
        return dest, proof


def member_path(name):
    if name.startswith("./"):
        name = name[2:]
    if not name or name == ".":
        return None
    if name.startswith("/") or "\\" in name or "\0" in name:
        raise ValueError("unsafe archive member")
    if any(x in ("", ".", "..") for x in name.rstrip("/").split("/")):
        raise ValueError("archive member traversal")
    return PurePosixPath(name.rstrip("/"))


def ensure_parents(root, rel):
    target = root.joinpath(*rel.parts)
    current = root
    for part in rel.parts[:-1]:
        current /= part
        if current.is_symlink():
            raise ValueError("archive write through symbolic link")
        current.mkdir(mode=0o755, exist_ok=True)
        if not current.is_dir():
            raise ValueError("archive parent not directory")
    return target


def unpack_payload(stream, root, links):
    total = 0
    with tarfile.open(fileobj=stream, mode="r|*") as archive:
        for count, member in enumerate(archive, 1):
            if count > 50000:
                raise ValueError("archive member limit exceeded")
            rel = member_path(member.name)
            if rel is None:
                if not member.isdir():
                    raise ValueError("invalid archive root member")
                continue
            if member.isdir():
                target = ensure_parents(root, rel)
                if target.is_symlink() or rel in links:
                    raise ValueError("duplicate archive link/directory")
                target.mkdir(mode=0o755, exist_ok=True)
                if not target.is_dir():
                    raise ValueError("archive directory collision")
            elif member.issym() or member.islnk():
                target = ensure_parents(root, rel)
                if target.exists() or target.is_symlink() or rel in links:
                    raise ValueError("duplicate archive link")
                link = member.linkname
                if not link or link.startswith("/") or "\\" in link or "\0" in link:
                    raise ValueError("absolute or malformed archive link")
                base = rel.parent.as_posix() if member.issym() else ""
                normalized = posixpath.normpath(posixpath.join(base, link))
                if normalized == ".." or normalized.startswith("../") or normalized.startswith("/"):
                    raise ValueError("archive link escapes extraction root")
                links[rel] = (member.issym(), link, normalized)
            elif member.isfile():
                target = ensure_parents(root, rel)
                if target.exists() or target.is_symlink() or rel in links:
                    raise ValueError("duplicate archive file")
                total += member.size
                if total > 1024 * 1024 * 1024 or member.size < 0:
                    raise ValueError("archive size limit exceeded")
                with archive.extractfile(member) as src, target.open("xb") as output:
                    shutil.copyfileobj(src, output)
                if target.stat().st_size != member.size:
                    raise ValueError("truncated archive file")
                target.chmod(member.mode & 0o777 & ~0o022)
            else:
                raise ValueError("special archive member rejected")


def finish_links(root, links):
    # Create hardlinks only to regular real files. No extraction through symlinks.
    # Compare canonical paths: on Windows the temp root may use an 8.3 short name
    # (e.g. KETAMA~1) while resolve() returns the long path, which would make every
    # legitimate in-root link look like an escape.
    resolved_root = root.resolve()
    for rel, (sym, link, normalized) in links.items():
        if not sym:
            source = root / normalized
            if not regular(source) or not source.resolve().is_relative_to(resolved_root):
                raise ValueError("invalid archive hardlink target")
            os.link(source, ensure_parents(root, rel))
    for rel, (sym, link, _) in links.items():
        if sym:
            os.symlink(link, ensure_parents(root, rel))
    for rel in links:
        if not (root / rel).resolve(strict=False).is_relative_to(resolved_root):
            raise ValueError("archive symlink escapes extraction root")


def extract_debs(packages, root, merged_usr):
    links = {}
    for path, proof in packages:
        if digest(path) != proof["sha256"]:
            raise ValueError("package integrity changed before extraction")
        with subprocess.Popen(["/usr/bin/dpkg-deb", "--fsys-tarfile", str(path)],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            try:
                unpack_payload(proc.stdout, root, links)
            except BaseException:
                proc.kill()
                raise
            finally:
                proc.stdout.close()
            if proc.wait() != 0:
                raise ValueError("Debian archive payload extraction failed")
    finish_links(root, links)
    if merged_usr:
        # Noble uses merged /usr. Explicit confined relative links; no host chroot.
        for name in ("lib", "bin", "sbin", "lib64"):
            target = root / name
            if not target.exists() and not target.is_symlink() and (root / "usr" / name).is_dir():
                target.symlink_to("usr/" + name, target_is_directory=True)


def tree_hash(root):
    """Hash every path, mode and content/link, deterministically."""
    h = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            entry = ["link", rel, os.readlink(path)]
        elif path.is_dir():
            entry = ["dir", rel]
        elif regular(path):
            entry = ["file", rel, stat.S_IMODE(path.stat().st_mode), digest(path)]
        else:
            raise ValueError("unexpected installed filesystem object")
        h.update(json.dumps(entry, separators=(",", ":")).encode() + b"\n")
    return h.hexdigest()


def install(runtimes, component, packages, validator, merged_usr=False):
    identity = hashlib.sha256("\n".join(proof["sha256"] for _, proof in packages).encode()).hexdigest()[:20]
    dest = runtimes / f"{component}-{identity}"
    if dest.exists() or dest.is_symlink():
        if dest.is_symlink() or not dest.is_dir():
            raise ValueError("runtime cache path is not a real directory")
        cached = unique_json(bounded_read(dest / "manifest.json", 1024 * 1024))
        if cached["component"] != component or [x["sha256"] for x in cached["packages"]] != [x["sha256"] for _, x in packages] or tree_hash(dest / "root") != cached["tree_sha256"]:
            raise ValueError(f"cached runtime integrity mismatch: {dest}")
        validator(dest / "root")
        return dest / "root", cached
    with tempfile.TemporaryDirectory(prefix=".staging-", dir=runtimes) as work:
        stage = Path(work) / "release"
        stage.mkdir(mode=0o700)
        root = stage / "root"
        root.mkdir(mode=0o755)
        extract_debs(packages, root, merged_usr)
        validator(root)
        manifest = {"schema": 1, "component": component, "packages": [proof for _, proof in packages],
                    "tree_sha256": tree_hash(root), "execution_validated": False}
        atom_json(stage / "manifest.json", manifest)
        os.rename(stage, dest)
    return dest / "root", manifest


def validate_guest(root, arch):
    binary = root / "usr/bin/sqlite3"
    info = elf_metadata(binary)
    if info["guest_arch"] != arch or not info["interpreter"]:
        raise ValueError("unexpected installed guest application/ISA")
    loader = (root / info["interpreter"].lstrip("/")).resolve(strict=True)
    if not loader.is_relative_to(root) or elf_metadata(loader)["guest_arch"] != arch:
        raise ValueError("guest loader mismatch")
    if not os.access(binary, os.X_OK):
        raise ValueError("guest application not executable")


def validate_qemu(root, guests):
    for guest in guests:
        exe = root / "usr/bin" / f"qemu-{guest}-static"
        info = elf_metadata(exe)
        if info["guest_arch"] != "x86_64" or info["interpreter"] or not os.access(exe, os.X_OK):
            raise ValueError("QEMU host architecture/static executable mismatch")


def read_mapping(path):
    if not path.exists():
        return {}
    data = unique_json(bounded_read(path, 1024 * 1024))
    if not isinstance(data, dict):
        raise ValueError("runtime registry must be a JSON object")
    return data


def main(argv=None):
    p = argparse.ArgumentParser(prog="chimera setup", description=__doc__)
    p.add_argument("--host-os", default="linux", choices=("linux",))
    p.add_argument("--host-isa", default="x86_64", choices=("x86_64",))
    p.add_argument("--guest-arch", "--arch", action="append", choices=tuple(ARCH), help="defaults to aarch64 and riscv64")
    p.add_argument("--metadata-dir", type=Path, action="append", default=[])
    p.add_argument("--package-cache", type=Path, action="append", default=[])
    p.add_argument("--offline", action="store_true")
    p.add_argument("--plan", action="store_true", help="print pins, no writes, downloads or execution")
    p.add_argument("--trust-sources", action="store_true", help="authorize user-local installation of these official Ubuntu packages")
    p.add_argument("--latest-signed", action="store_true", help="resolve latest GPG-signed Ubuntu Noble package versions instead of exact patch pins")
    a = p.parse_args(argv)
    guests = tuple(dict.fromkeys(a.guest_arch or tuple(ARCH)))
    plan = {"host": f"{a.host_os}/{a.host_isa}", "guests": list(guests), "engine": "qemu-user-static",
            "recipes": {"qemu": QEMU, **{g: records(g) for g in guests}},
            "scope": "minimal Ubuntu Noble SQLite/libc rootfs, not a general distro or sandbox",
            "install_scope": str(Path.home() / ".chimera"), "guest_execution": False,
            "wine": "not provisioned by this recipe; requires a separately validated host-compatible package closure",
            "dxvk": "not provisioned by this recipe; requires an independently validated release/ABI and Wine integration"}
    if a.plan:
        print(json.dumps(plan, indent=2))
        return 0
    if not a.trust_sources:
        p.error("setup requires --trust-sources; use --plan to inspect first")
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        p.error("this optional Ubuntu helper requires a Linux x86_64 process host (including WSL2)")
    missing_ubuntu = [
        str(req) for req in (KEYRING, Path("/usr/lib/apt/apt-helper"), Path("/usr/bin/dpkg-deb"))
        if not req.is_file()
    ]
    if missing_ubuntu:
        print(
            "chimera setup: optional Ubuntu 24.04 (Noble) host helper only; missing "
            + ", ".join(missing_ubuntu)
            + ". On non-Ubuntu Linux, install qemu-user and guest libraries via your distro package manager.",
            file=sys.stderr,
        )
        return 1
    try:
        import fcntl
        home = local_dir(Path.home() / ".chimera")
        runtimes = local_dir(home / "runtimes")
        cache = local_dir(home / "cache")
        lockfile = runtimes / ".setup.lock"
        fd = os.open(lockfile, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            metadata = [*a.metadata_dir, Path("/var/lib/apt/lists")]
            sources = Sources(cache, metadata, a.package_cache, a.offline, allow_rolling=a.latest_signed)
            qemu_package = [sources.package(QEMU, "amd64")]
            qroot, qmanifest = install(runtimes, "qemu-linux-x86_64", qemu_package,
                                        lambda root: validate_qemu(root, guests))
            rootfs = read_mapping(runtimes / "rootfs.json")
            profile = read_mapping(runtimes / "profile.json")
            if profile and profile.get("schema") != 1:
                raise ValueError("unsupported runtime profile schema")
            profile.setdefault("schema", 1)
            tools = profile.setdefault("tools", {})
            root_records = profile.setdefault("rootfs", {})
            if not isinstance(tools, dict) or not isinstance(root_records, dict):
                raise ValueError("runtime profile maps are malformed")
            for guest in guests:
                packages = [sources.package(record, ARCH[guest]) for record in records(guest)]
                root, manifest = install(runtimes, f"ubuntu-noble-{guest}", packages,
                                        lambda root, guest=guest: validate_guest(root, guest), merged_usr=True)
                rootfs[guest] = str(root)
                root_records[guest] = {"path": str(root), "manifest": str(root.parent / "manifest.json"),
                                       "version": "Ubuntu 24.04 Noble pinned SQLite 3.45.1"}
                qemu = qroot / "usr/bin" / f"qemu-{guest}-static"
                entry = {"path": str(qemu), "sha256": digest(qemu), "version": QEMU[1],
                         "manifest": str(qroot.parent / "manifest.json")}
                tools[f"qemu-{guest}"] = entry
                tools[f"qemu-{guest}-static"] = entry
                print(json.dumps({"guest": guest, "rootfs": str(root),
                                  "application": str(root / "usr/bin/sqlite3"), "qemu": str(qemu),
                                  "status": "installed_verified_files_not_executed"}))
            atom_json(runtimes / "rootfs.json", rootfs)
            atom_json(runtimes / "profile.json", profile)
            print(f"Installed local profile at {runtimes / 'profile.json'}")
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, tarfile.TarError, subprocess.SubprocessError) as exc:
        print(f"chimera setup: {exc}", file=sys.stderr)
        return 1
