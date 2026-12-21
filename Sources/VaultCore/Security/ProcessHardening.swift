import Darwin

/// Process-level crash hardening applied before unlocking vault secrets.
public enum ProcessHardening {
    /// Sets `RLIMIT_CORE = 0` so unexpected process crashes do not write decrypted memory to core dump files.
    @discardableResult
    public static func disableCoreDumps() -> Bool {
        var limit = rlimit(rlim_cur: 0, rlim_max: 0)
        return setrlimit(RLIMIT_CORE, &limit) == 0
    }
}
