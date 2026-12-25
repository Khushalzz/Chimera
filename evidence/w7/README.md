# W7 evidence

Zero receipts on the development host: it is Windows x86_64 with no Mac, Xcode,
iOS Simulator or paired device. `tests/test_phase2_w7_ios_inspect.py` and
`tests/test_phase2_w7_ios_plan_run.py` (51 tests) use mocked `simctl`/`devicectl` calls
and are **not** execution evidence.

Real receipts can only be produced on macOS with Xcode via `lab/w7/build_sim_app.sh`
and `lab/w7/run_and_record.py`.
