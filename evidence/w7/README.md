# W7 evidence

Zero receipts on the development host: it is Windows x86_64 with no Mac, Xcode,
iOS Simulator or paired device. `tests/test_phase2_w7_ios_inspect.py` and
`tests/test_phase2_w7_ios_plan_run.py` use mocked `simctl`/`devicectl` calls
and are **not** execution evidence.

GitHub-hosted verification (combined `lab-macos` job on `macos-latest` arm64, iOS runtime
26.5.0) produced a genuine Simulator execution receipt:
`darwin-aarch64-to-ios-simulator-aarch64__chimera-ios-sim.json` (commit `580bbec`).
It records `xcrun simctl launch --console` stdout `CHIMERA_IOS_SIM_OK args=0` with exit
status 0 and `observable_output_match=true` after 251.894s on the runner (first-boot
simulator startup is slow; bounded run budget is 420s). It proves Simulator
install/launch and clean exit of a self-authored CLI fixture, not UIKit app behavior.

Physical iOS device (`devicectl`) routes remain Experimental and have zero receipts.
