# W7 iOS Simulator lab app

- `main.swift`: self-authored command-line-style iOS Simulator executable printing
  `CHIMERA_IOS_SIM_OK` and exiting 0 (no UIKit run loop).
- `build_sim_app.sh`: builds a flat `ChimeraLab.app` with `xcrun swiftc` for
  `arm64-apple-ios16.0-simulator` and writes `Info.plist` with
  `CFBundleSupportedPlatforms = [iPhoneSimulator]`.
- `run_and_record.py`: plans and executes through `chimera.ios_backend` and writes a
  schema-1 receipt to `evidence/w7/` only on genuine marker + clean exit.

```bash
bash lab/w7/build_sim_app.sh "$RUNNER_TEMP/chimera-ios-app"
python lab/w7/run_and_record.py --app "$RUNNER_TEMP/chimera-ios-app/ChimeraLab.app"
```
