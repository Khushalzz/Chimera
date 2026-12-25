# Supplemental artifact inspection for routing

Use `chimera.artifact_inspection.inspect_artifact(path)` for a normalized
`TargetSpec`; it builds on existing bounded `metadata.classify_binary`.
Install optional dependencies in a project environment with
`python -m pip install -r requirements-inspect.txt` for PE import scanning.
Do not install globally or download automatically.

* ELF: direct DT_NEEDED and PT_INTERP from bounded program headers; no ldd or
  guest execution. A System V ELF header alone doesn't establish Linux.
* PE: use pefile to read ordinary/delay-load DLL descriptors; if unavailable or
  incomplete, dependency and graphics fingerprints remain unknown. The
  subsystem hint distinguishes Windows user programs, native subsystem and EFI.
* Mach-O: LC_BUILD_VERSION/LC_VERSION_MIN and dylib commands per validated slice.
  Fat bundles with conflicting or missing slice platform information are not
  claimed as macOS. Dependencies are the slice union; inspect details per slice.
* APK: conventional native-library ABI directories and DEX filename hints,
  no extraction of JNI libraries. Pass an explicit trusted AAPT2 executable
  with `inspect_artifact(path, aapt2=...)` to decode package and SDK hints.
  Without it, package metadata is not guessed.

`None` means an unknown/unavailable field; an empty dependency/graphics tuple
means no *direct, recognized* declarations were seen, not that an application
has no dependencies or graphics. `target_os` uses lowercase normalized labels
and can be unknown. Dynamic loading, transitive dependencies, drivers, code
signing, APK manifest authenticity, runtime API support and GPU compatibility
are not established. A router may require further checks even when inspection
succeeds. No analysis launches the application.
