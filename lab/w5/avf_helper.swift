// Self-authored Apple Virtualization Framework helper for Chimera W5.
//
// Build (macOS 13+ with Xcode command line tools):
//   swiftc -parse-as-library -o avf-helper lab/w5/avf_helper.swift \
//          -framework Virtualization
//   codesign --force --sign - --entitlements lab/w5/avf_helper.entitlements avf-helper
//
// Then pin the SHA-256 in CHIMERA_AVF_HELPER_SHA256 (see docs/phase2-integration/w5.md).
// Chimera never compiles, signs or downloads this helper itself. The helper has no
// networking, no directory sharing and no host device passthrough.

import Foundation
import Virtualization

struct Config {
    var memoryMiB: Int = 512
    var cpus: Int = 1
    var kernel: URL?
    var initrd: URL?
    var cmdline: String = ""
    var disk: URL?
    var serialLog: URL?
    var stopFile: URL?

    static func parse(_ args: [String]) throws -> Config {
        var cfg = Config()
        var i = 1
        while i < args.count {
            let flag = args[i]
            guard i + 1 < args.count else { throw NSError(domain: "chimera.avf", code: 2,
                userInfo: [NSLocalizedDescriptionKey: "missing value for \(flag)"]) }
            let value = args[i + 1]
            i += 2
            switch flag {
            case "--memory-mib": cfg.memoryMiB = Int(value) ?? 0
            case "--cpus": cfg.cpus = Int(value) ?? 0
            case "--kernel": cfg.kernel = URL(fileURLWithPath: value)
            case "--initrd": cfg.initrd = URL(fileURLWithPath: value)
            case "--cmdline": cfg.cmdline = value
            case "--disk": cfg.disk = URL(fileURLWithPath: value)
            case "--serial-log": cfg.serialLog = URL(fileURLWithPath: value)
            case "--stop-file": cfg.stopFile = URL(fileURLWithPath: value)
            default: throw NSError(domain: "chimera.avf", code: 2,
                userInfo: [NSLocalizedDescriptionKey: "unknown flag \(flag)"])
            }
        }
        guard cfg.memoryMiB >= 128 && cfg.memoryMiB <= 16384, cfg.cpus >= 1 && cfg.cpus <= 16 else {
            throw NSError(domain: "chimera.avf", code: 2,
                userInfo: [NSLocalizedDescriptionKey: "invalid resource limits"])
        }
        guard (cfg.kernel == nil) != (cfg.disk == nil) else {
            throw NSError(domain: "chimera.avf", code: 2,
                userInfo: [NSLocalizedDescriptionKey: "exactly one of --kernel or --disk is required"])
        }
        return cfg
    }
}

@main
struct AVFHelper {
    static func main() async throws {
        let cfg = try Config.parse(CommandLine.arguments)
        let config = VZVirtualMachineConfiguration()
        config.memorySize = UInt64(cfg.memoryMiB) * 1024 * 1024
        config.cpuCount = cfg.cpus

        if let kernel = cfg.kernel {
            let boot = VZLinuxBootLoader(kernelURL: kernel)
            boot.initialRamdiskURL = cfg.initrd
            boot.commandLine = cfg.cmdline
            config.bootLoader = boot
        }
        if let disk = cfg.disk {
            let attachment = try VZDiskImageStorageDeviceAttachment(url: disk, readOnly: true)
            let storage = VZVirtioBlockDeviceConfiguration(attachment: attachment)
            config.storageDevices = [storage]
        }
        // No network devices, no shared directories, no entropy beyond the default.
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration()
        if let log = cfg.serialLog {
            FileManager.default.createFile(atPath: log.path, contents: nil)
            let handle = try FileHandle(forWritingTo: log)
            serial.attachment = VZFileHandleSerialPortAttachment(
                fileHandleForReading: FileHandle.nullDevice,
                fileHandleForWriting: handle)
        } else {
            serial.attachment = VZFileHandleSerialPortAttachment(
                fileHandleForReading: FileHandle.nullDevice,
                fileHandleForWriting: FileHandle.standardOutput)
        }
        config.serialPorts = [serial]
        try config.validate()

        let vm = VZVirtualMachine(configuration: config)
        let delegate = StopDelegate()
        vm.delegate = delegate
        try await vm.start()

        // Poll the stop file at a bounded cadence; Chimera creates it on graceful shutdown.
        while vm.state != .stopped {
            if let stop = cfg.stopFile, FileManager.default.fileExists(atPath: stop.path) {
                fputs("CHIMERA_AVF_STOP_FILE\n", stderr)
                try? await vm.requestStop()
                break
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        // The host observer classifies host-terminated runs as non-clean exits.
        exit(vm.state == .stopped ? 0 : 1)
    }
}

final class StopDelegate: NSObject, VZVirtualMachineDelegate {
    func guestDidStop(_ virtualMachine: VZVirtualMachine) {}
    func virtualMachine(_ virtualMachine: VZVirtualMachine,
                        didStopWithError error: Error) {
        fputs("CHIMERA_AVF_GUEST_ERROR: \(error)\n", stderr)
    }
}
