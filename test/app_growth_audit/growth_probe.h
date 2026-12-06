/* Lab-only: test whether a temporary growth VMA supplies a range oracle.
 * This changes this dedicated fixture's address space; it is not read-only.
 * Never munmap a queried hole wholesale: remove only the anchor-owned VMA. */
static uintptr_t anchor_start(uintptr_t anchor, uintptr_t low) {
    struct snapshot m = maps_read();
    uintptr_t result = 0;
    for (unsigned i = 0; m.complete && i < m.n; ++i)
        if (m.rows[i].lo <= anchor && m.rows[i].hi == anchor + page && m.rows[i].lo >= low)
            result = m.rows[i].lo;
    free(m.rows);
    return result;
}
static int range_empty(uintptr_t lo, uintptr_t hi) {
    struct snapshot m = maps_read();
    int ok = m.complete && lo < hi;
    for (unsigned i = 0; ok && i < m.n; ++i)
        if (m.rows[i].lo < hi && lo < m.rows[i].hi) ok = 0;
    free(m.rows);
    return ok;
}
static void growth_one(FILE *out, const int pipes[2], uintptr_t lo, uintptr_t hi, unsigned method) {
    uintptr_t anchor = hi - page;
    uint64_t wall = ns(CLOCK_MONOTONIC), cpu = ns(CLOCK_THREAD_CPUTIME_ID);
    int empty = range_empty(lo, hi), copied = 0, mapped = 0, maperr = 0, released = 0;
    uintptr_t start = 0;
    if (empty) {
        void *p = mmap((void *)anchor, page, method == 2 ? PROT_NONE : PROT_READ,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN | MAP_FIXED_NOREPLACE, -1, 0);
        maperr = p == MAP_FAILED ? errno : 0;
        if (p != MAP_FAILED && p != (void *)anchor) munmap(p, page);
        if (p == (void *)anchor) {
            mapped = 1;
            if (method == 1) {
                char discard;
                struct iovec dst = {&discard, 1}, src = {(void *)lo, 1};
                ssize_t rc = syscall(SYS_process_vm_readv, getpid(), &dst, 1, &src, 1, 0);
                copied = rc < 0 ? -errno : (int)rc;
            } else copied = copy_one(pipes, lo);
            start = anchor_start(anchor, lo);
            if (start) released = munmap((void *)start, hi - start) == 0;
        }
    }
    fprintf(out, "{\"low\":\"%" PRIxPTR "\",\"high\":\"%" PRIxPTR
        "\",\"method\":%u,\"empty\":%d,\"mapped\":%d,\"mmap_errno\":%d,"
        "\"copy\":%d,\"actual_start\":\"%" PRIxPTR "\",\"expanded\":%d,"
        "\"released\":%d,\"cpu_ns\":%" PRIu64 ",\"wall_ns\":%" PRIu64 "}",
        lo, hi, method, empty, mapped, maperr, copied, start, start == lo, released,
        ns(CLOCK_THREAD_CPUTIME_ID) - cpu, ns(CLOCK_MONOTONIC) - wall);
}
static void growth_audit(FILE *out, const int pipes[2], uintptr_t address, unsigned count) {
    struct rlimit stack;
    int rl = getrlimit(RLIMIT_STACK, &stack);
    fprintf(out, "\"kind\":\"growth_range_calibration\",\"known_address\":%d,"
        "\"stack_limit\":%llu,\"growth\":[", !!address,
        (unsigned long long)(rl ? 0 : stack.rlim_cur));
    unsigned comma = 0;
    if (address && address > 32 * page && count < 512) {
        uintptr_t lo = address - 32 * page, hi = address + ((uintptr_t)count + 16) * page;
        for (unsigned method = 0; method < 3; ++method) {
            if (comma++) fputc(',', out);
            growth_one(out, pipes, lo, hi, method);
        }
    } else {
        struct snapshot m = maps_read();
        uintptr_t previous = 64 * 1024, base = 0;
        for (unsigned i = 0; m.complete && i < m.n; ++i) {
            if (m.rows[i].lo > previous && m.rows[i].lo - previous > 32 * 1024 * 1024) {
                base = previous + 8 * 1024 * 1024; break;
            }
            previous = m.rows[i].hi;
        }
        free(m.rows);
        size_t spans[] = {4 * page, 64 * 1024, 1024 * 1024, 4 * 1024 * 1024};
        if (base) for (unsigned i = 0; i < sizeof(spans)/sizeof(spans[0]); ++i)
            for (unsigned method = 0; method < 3; ++method) {
                if (comma++) fputc(',', out);
                growth_one(out, pipes, base, base + spans[i], method);
            }
    }
    fputc(']', out);
}
