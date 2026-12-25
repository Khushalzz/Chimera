import Foundation

// Self-authored command-line style iOS Simulator executable. No UIKit run loop, so
// `xcrun simctl launch --console-pty` attaches its stdout/stderr and returns the
// child's exit status deterministically.
let count = CommandLine.arguments.count - 1
print("CHIMERA_IOS_SIM_OK args=\(count)")
fflush(stdout)
exit(0)
