import AppKit
import Foundation

/// Parsed command-line options for `OpenVault-MacReview`.
private struct MacReviewOptions: Sendable {
    var outputDir: URL
    var localeIdentifier: String?
    var forceRTL: Bool
    var runInteractions: Bool
    var captureBoards: Bool
    var includeDarkHighContrast: Bool
    var showHelp: Bool

    static func parse(_ args: [String]) throws -> MacReviewOptions {
        var outputDirPath: String?
        var localeIdentifier: String?
        var forceRTL = false
        var explicitInteractions = false
        var explicitBoards = false
        var explicitAll = false
        var includeDarkHighContrast = false
        var showHelp = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--output-dir":
                guard index + 1 < args.count else {
                    throw CLIError.missingValue("--output-dir")
                }
                outputDirPath = args[index + 1]
                index += 2
            case "--locale":
                guard index + 1 < args.count else {
                    throw CLIError.missingValue("--locale")
                }
                localeIdentifier = args[index + 1]
                index += 2
            case "--rtl":
                forceRTL = true
                index += 1
            case "--check-interactions":
                explicitInteractions = true
                index += 1
            case "--capture-boards":
                explicitBoards = true
                index += 1
            case "--check-all":
                explicitAll = true
                index += 1
            case "--dark-high-contrast":
                includeDarkHighContrast = true
                index += 1
            case "-h", "--help":
                showHelp = true
                index += 1
            case "-NSDocumentRevisionsDebugMode", "-ApplePersistenceIgnoreState":
                // Ignore standard AppKit/Xcode launch flags if forwarded.
                index += 2
            default:
                throw CLIError.unknownArgument(arg)
            }
        }

        let runInteractions: Bool
        let captureBoards: Bool
        if explicitAll || (!explicitInteractions && !explicitBoards) {
            runInteractions = true
            captureBoards = true
        } else {
            runInteractions = explicitInteractions
            captureBoards = explicitBoards
        }

        let outputDir: URL
        if let outputDirPath {
            outputDir = URL(fileURLWithPath: (outputDirPath as NSString).expandingTildeInPath, isDirectory: true)
        } else {
            outputDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-mac-review", isDirectory: true)
        }

        return MacReviewOptions(
            outputDir: outputDir,
            localeIdentifier: localeIdentifier,
            forceRTL: forceRTL,
            runInteractions: runInteractions,
            captureBoards: captureBoards,
            includeDarkHighContrast: includeDarkHighContrast,
            showHelp: showHelp
        )
    }

    enum CLIError: Error, CustomStringConvertible {
        case missingValue(String)
        case unknownArgument(String)

        var description: String {
            switch self {
            case .missingValue(let flag):
                return "Missing value for option '\(flag)'."
            case .unknownArgument(let arg):
                return "Unknown argument '\(arg)'."
            }
        }
    }
}

@MainActor
private final class MacReviewAppDelegate: NSObject, NSApplicationDelegate {
    private let options: MacReviewOptions

    init(options: MacReviewOptions) {
        self.options = options
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        OffscreenRenderer.configureHeadlessApplication()

        Task { @MainActor in
            let exitCode = await self.execute()
            fflush(stdout)
            fflush(stderr)
            Foundation.exit(exitCode)
        }
    }

    private func execute() async -> Int32 {
        var hadFailure = false

        if options.runInteractions {
            print("==> Running macOS behavioral & security checks...")
            let checker = MacInteractionChecks()
            let results = await checker.runAll()
            let failedCount = results.filter { !$0.passed }.count
            if failedCount > 0 {
                hadFailure = true
                fputs("[FAIL] \(failedCount) of \(results.count) interaction checks failed.\n", stderr)
            } else {
                print("[PASS] All \(results.count) interaction checks passed.")
            }
        }

        if options.captureBoards {
            let appearances: [RenderAppearance] = options.includeDarkHighContrast
                ? [.darkHighContrast]
                : RenderAppearance.standardCases
            let totalCount = MacBoardSnapshots.allBoards.count * appearances.count
            print("==> Capturing \(MacBoardSnapshots.allBoards.count) macOS design boards (\(totalCount) PNGs) -> \(options.outputDir.path)")
            do {
                let capturer = MacBoardSnapshots()
                let locale = options.localeIdentifier.map(Locale.init(identifier:))
                let manifest = try await capturer.captureAll(
                    outputDir: options.outputDir,
                    locale: locale,
                    forceRTL: options.forceRTL,
                    appearances: appearances
                )
                if manifest.captureCount != totalCount {
                    hadFailure = true
                    fputs("[FAIL] Expected \(totalCount) captures, got \(manifest.captureCount).\n", stderr)
                } else {
                    print("[PASS] Verified all \(manifest.captureCount) macOS board captures.")
                }
            } catch {
                hadFailure = true
                fputs("[FAIL] Board capture failed: \(error)\n", stderr)
            }
        }

        if hadFailure {
            fputs("==> OpenVault-MacReview FAILED.\n", stderr)
            return 1
        }
        print("==> OpenVault-MacReview PASSED.")
        return 0
    }
}

@main
@MainActor
enum MacReviewApp {
    static func main() {
        let rawArgs = Array(CommandLine.arguments.dropFirst())
        let options: MacReviewOptions
        do {
            options = try MacReviewOptions.parse(rawArgs)
        } catch {
            fputs("Error: \(error)\n", stderr)
            printUsage()
            Foundation.exit(2)
        }

        if options.showHelp {
            printUsage()
            Foundation.exit(0)
        }

        let app = NSApplication.shared
        OffscreenRenderer.configureHeadlessApplication()

        let delegate = MacReviewAppDelegate(options: options)
        app.delegate = delegate
        withExtendedLifetime(delegate) {
            app.run()
        }
    }

    private static func printUsage() {
        print("""
        Usage: OpenVault-MacReview [options]
          --output-dir <DIR>     Directory for light/, dark/, and manifest.json output
          --check-interactions   Run behavioral, clipboard, ViewModel, and localization checks
          --capture-boards       Capture all 13 macOS design boards in Light and Dark appearance
          --check-all            Run both interaction checks and board captures (default)
          -h, --help             Show this help text
        """)
    }
}
