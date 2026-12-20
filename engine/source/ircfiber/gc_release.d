/**
 * Returns whole idle GC pools to the OS after an allocation burst, for the
 * engine and the connection holder.
 *
 * druntime keeps every pool it has mapped. After a burst (a relay backlog in
 * the holder, a roster or snapshot spike in the engine) the high-water heap
 * stays resident as free GC memory against the container ceiling, and only
 * `GC.minimize()` unmaps it, one fully idle pool at a time. Both binaries call
 * `releaseIdleGcPools` from their 30 s memory sampler: it collects only when
 * free heap clearly dominates live data, and at most once per cooldown, so the
 * steady state pays no extra pause.
 */
module ircfiber.gc_release;

/// Free GC heap above which idle pools are handed back (and only if it is also
/// several times the live heap); bursts leave far more than this behind.
enum ulong GC_RELEASE_FREE_BYTES = 256UL * 1024 * 1024;
/// Free heap must be at least this multiple of the used heap.
enum ulong GC_RELEASE_FREE_TO_USED = 4;
/// At most one forced collection per cooldown, even when fragmentation keeps
/// every pool partly live and nothing can be released.
enum long GC_RELEASE_COOLDOWN_MS = 5 * 60 * 1000;

/// Whether a release attempt is due. `lastMs` is the monotonic time of the
/// previous attempt, 0 before the first.
bool gcReleaseDue(ulong freeBytes, ulong usedBytes, long nowMs, long lastMs) pure nothrow @nogc @safe {
    if (freeBytes < GC_RELEASE_FREE_BYTES || freeBytes < GC_RELEASE_FREE_TO_USED * usedBytes)
        return false;
    return lastMs == 0 || nowMs - lastMs >= GC_RELEASE_COOLDOWN_MS;
}

/// Collects and returns whole idle GC pools to the OS when free heap dominates,
/// logging `gc_pools_released` under `component`. `lastMs` carries the time of
/// the previous attempt between calls.
void releaseIdleGcPools(string component, ref long lastMs) {
    import core.memory : GC;
    import core.time : MonoTime;
    import std.conv : to;
    import ircfiber.logging : logJsonMap;
    const before = GC.stats();
    const nowMs = (MonoTime.currTime - MonoTime.zero).total!"msecs";
    if (!gcReleaseDue(before.freeSize, before.usedSize, nowMs, lastMs)) return;
    lastMs = nowMs;
    GC.collect();
    GC.minimize();
    const after = GC.stats();
    logJsonMap("info", component, "Returned idle GC pools", ["event": "gc_pools_released",
        "freeBytesBefore": before.freeSize.to!string, "freeBytesAfter": after.freeSize.to!string,
        "usedBytesAfter": after.usedSize.to!string]);
}

unittest {
    enum ulong MiB = 1024UL * 1024;
    // Steady state: free heap of the same order as the live heap stays mapped.
    assert(!gcReleaseDue(900 * MiB, 400 * MiB, 1_000, 0));
    // A small process never qualifies, however lopsided its ratio.
    assert(!gcReleaseDue(200 * MiB, 0, 1_000, 0));
    // After a burst free heap dominates: the first attempt is due.
    assert(gcReleaseDue(1_900 * MiB, 400 * MiB, 1_000, 0));
    // One attempt per cooldown, even when the last one released nothing.
    assert(!gcReleaseDue(1_900 * MiB, 400 * MiB, 1_000 + GC_RELEASE_COOLDOWN_MS - 1, 1_000));
    assert(gcReleaseDue(1_900 * MiB, 400 * MiB, 1_000 + GC_RELEASE_COOLDOWN_MS, 1_000));
}
