import Darwin

/// Process-level crash and diagnostics hardening applied before unlocking vault secrets.
public enum ProcessHardening {
    /// Sets `RLIMIT_CORE = 0` so unexpected process crashes do not write decrypted memory to core dump files,
    /// and clears `CFNETWORK_DIAGNOSTICS` to prevent environment-based CFNetwork credential header logging.
    @discardableResult
    public static func disableCoreDumps() -> Bool {
        _ = unsetenv("CFNETWORK_DIAGNOSTICS")
        var limit = rlimit(rlim_cur: 0, rlim_max: 0)
        return setrlimit(RLIMIT_CORE, &limit) == 0
    }
}
