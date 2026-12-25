import Foundation

// Self-authored command-line style iOS Simulator executable. No UIKit run loop, so
// `xcrun simctl launch --console` attaches its stdout/stderr without PTY EOF hangs.
let count = CommandLine.arguments.count - 1
print("CHIMERA_IOS_SIM_OK args=\(count)")
fflush(stdout)
// Give FrontBoard/SpringBoard launch registration a bounded moment to complete so a
// millisecond-exit process is not misreported as "launched, but has since exited".
Thread.sleep(forTimeInterval: 1.0)
exit(0)
