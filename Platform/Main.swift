//
// Copyright © 2020 osy. All rights reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

import Logging
import TipKit
#if os(macOS)
import AppKit
#else
import UIKit
#endif

let logger = Logger(label: "com.utmapp.UTM") { label in
    var utmLogger = UTMLoggingSwift(label: label)
    var stdOutLogger = StreamLogHandler.standardOutput(label: label)
    #if DEBUG
    utmLogger.logLevel = .debug
    stdOutLogger.logLevel = .debug
    #endif
    return MultiplexLogHandler([
        utmLogger,
        stdOutLogger
    ])
}

@main
class Main {
    static var jitAvailable = true
    
    static func main() {
        #if DEBUG
        UTMTestSupport.applyLaunchArguments()
        #endif
        if isTestHost {
            UTMPatches.patchAll()
            #if os(iOS) || os(visionOS)
            registerDefaultsFromSettingsBundle()
            #endif
            runAsTestHost()
            return
        }
        #if (os(iOS) || os(visionOS)) && WITH_JIT
        // check if we have jailbreak
        if jb_spawn_ptrace_child(CommandLine.argc, CommandLine.unsafeArgv) {
            logger.info("JIT: ptrace() child spawn trick")
        } else if jb_has_jit_entitlement() {
            logger.info("JIT: found entitlement")
        } else if jb_has_cs_disabled() {
            logger.info("JIT: CS_KILL disabled")
        } else if jb_enable_ptrace_hack() {
            logger.info("JIT: ptrace() hack supported")
        } else {
            logger.info("JIT: ptrace() hack failed")
            jitAvailable = false
        }
        // raise memlimits on jailbroken devices
        if jb_increase_memlimit() {
            logger.info("MEM: successfully removed memory limits")
        }
        #endif
        // do patches
        UTMPatches.patchAll()
        #if os(iOS) || os(visionOS)
        // register defaults
        registerDefaultsFromSettingsBundle()
        // register tips
        if #available(iOS 17, macOS 14, *) {
            #if DEBUG
            // a tip's popover would cover the toolbar the UI tests drive
            if UTMTestSupport.isTestMode {
                Tips.hideAllTipsForTesting()
            }
            #endif
            try? Tips.configure()
        }
        #endif
        #if os(iOS)
        startMemoryMonitor()
        #endif
        UTMApp.main()
    }
    
    /// True when XCTest loaded this app as the host for a unit test bundle.
    ///
    /// An app launched by a UI test runs normally even if the runner's environment reaches it.
    static private var isTestHost: Bool {
        #if DEBUG
        if CommandLine.arguments.contains(UTMTestSupport.testModeArgument) {
            return false
        }
        #endif
        let environment = ProcessInfo.processInfo.environment
        return environment["XCTestConfigurationFilePath"] != nil || environment["XCTestBundlePath"] != nil || environment["XCTestSessionIdentifier"] != nil
    }

    /// Runs an empty, invisible application so the test bundle can be injected
    /// without the home window opening, the VM list being scanned, or release
    /// notes being fetched.
    static private func runAsTestHost() {
        #if os(macOS)
        NSApplication.shared.setActivationPolicy(.prohibited)
        NSApplication.shared.run()
        #else
        _ = UIApplicationMain(CommandLine.argc, CommandLine.unsafeArgv, nil, nil)
        #endif
    }

    // https://stackoverflow.com/a/44675628
    static private func registerDefaultsFromSettingsBundle() {
        let userDefaults = UserDefaults.standard

        if let settingsURL = Bundle.main.url(forResource: "Root", withExtension: "plist", subdirectory: "Settings.bundle"),
            let settings = NSDictionary(contentsOf: settingsURL),
            let preferences = settings["PreferenceSpecifiers"] as? [NSDictionary] {

            var defaultsToRegister = [String: AnyObject]()
            for prefSpecification in preferences {
                if let key = prefSpecification["Key"] as? String,
                    let value = prefSpecification["DefaultValue"] {

                    defaultsToRegister[key] = value as AnyObject
                    logger.debug("registerDefaultsFromSettingsBundle: (\(key), \(value)) \(type(of: value))")
                }
            }
            
            // register version numbers
            if let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] {
                userDefaults.set(version, forKey: "LastBootedVersion")
            }
            if let build = Bundle.main.infoDictionary?["CFBundleVersion"] {
                userDefaults.set(build, forKey: "LastBootedBuild")
            }

            userDefaults.register(defaults: defaultsToRegister)
        } else {
            logger.debug("registerDefaultsFromSettingsBundle: Could not find Settings.bundle")
        }
    }
}

#if os(iOS)
import Darwin
import Metal

/// UTM fork: periodic memory breakdown for the 3D memory investigation.
/// footprint  = what jetsam compares against the per-process limit
/// graphics   = IOSurface/Metal memory charged to the app (ledger)
/// metal      = MTLDevice.currentAllocatedSize (all Metal heaps/resources)
/// internal   = anonymous memory (guest RAM, QEMU, DXMT CPU copies)
/// avail      = os_proc_available_memory(): headroom before the kill
private var memoryTimer: DispatchSourceTimer?
private let memoryDevice = MTLCreateSystemDefaultDevice()

private func logMemory() {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.stride / MemoryLayout<natural_t>.stride)
    let kr = withUnsafeMutablePointer(to: &info) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
            task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
        }
    }
    let mb: (UInt64) -> UInt64 = { $0 / 1_048_576 }
    let metal = mb(UInt64(memoryDevice?.currentAllocatedSize ?? 0))
    let avail = mb(UInt64(os_proc_available_memory()))
    if kr != KERN_SUCCESS {
        logger.error("MEM: task_info failed kr=\(kr) count=\(count); metal \(metal) MB avail \(avail) MB")
        return
    }
    logger.info("MEM: footprint \(mb(info.phys_footprint)) MB peak \(mb(UInt64(bitPattern: info.ledger_phys_footprint_peak))) | graphics \(mb(UInt64(bitPattern: info.ledger_tag_graphics_footprint))) | metal \(metal) | internal \(mb(info.internal)) | compressed \(mb(info.compressed)) | avail \(avail) MB")
}

/// Walk the address space and sum resident+compressed pages by VM user tag
/// and share mode, so "internal" can be split into guest RAM, malloc,
/// shared memory blobs, IOKit/Metal, etc.  Logged every 30 s, top 8 groups.
private var regionTick = 0
private func logRegions() {
    var totals: [String: UInt64] = [:]
    var address: mach_vm_address_t = 0
    var depth: natural_t = 0
    while true {
        var size: mach_vm_size_t = 0
        var info = vm_region_submap_info_data_64_t()
        var count = mach_msg_type_number_t(MemoryLayout<vm_region_submap_info_data_64_t>.stride / MemoryLayout<natural_t>.stride)
        let kr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                mach_vm_region_recurse(mach_task_self_, &address, &size, &depth, $0, &count)
            }
        }
        if kr != KERN_SUCCESS { break }
        if info.is_submap != 0 {
            depth += 1
            continue
        }
        let pages = UInt64(info.pages_resident) + UInt64(info.pages_swapped_out)
        if pages > 0 {
            let key = "tag\(info.user_tag)/sm\(info.share_mode)"
            totals[key, default: 0] += pages * UInt64(vm_page_size)
        }
        address += size
    }
    let top = totals.sorted { $0.value > $1.value }.prefix(8)
        .map { "\($0.key)=\($0.value / 1_048_576)" }.joined(separator: " ")
    logger.info("MEM regions (MB): \(top)")
}

private func startMemoryMonitor() {
    let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
    timer.schedule(deadline: .now() + 10, repeating: 10)
    timer.setEventHandler {
        logMemory()
        regionTick += 1
        if regionTick % 3 == 0 {
            logRegions()
        }
    }
    timer.resume()
    memoryTimer = timer
}
#endif
