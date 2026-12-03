// Android NDK, C++17. Call on a background thread in the process being checked.
#pragma once

#include <link.h>
#include <unistd.h>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <string_view>

namespace kclf_self_check {

enum class Status { complete, unavailable, incomplete };
// The two-argument scan keeps its original private-executable visitor contract.
enum class Scope { private_exec, file_mappings };

struct Sample {
    Status status = Status::unavailable;
    size_t maps_rows = 0;
    size_t loader_exec_ranges = 0;
    bool loader_events_checked = false;
};

struct Mapping {
    uintptr_t begin, end;              // Half-open address interval.
    uint64_t file_offset, inode;       // Offset belongs to begin.
    unsigned device_major, device_minor;
    std::string_view path;             // Full maps pathname, including any " (deleted)".
    const char* loader_name;           // For executable spans, nullptr means no executable PT_LOAD covers it.
    std::string_view perms;            // The four maps permission characters.
    bool whole_vma;                    // False for pieces split at a loader range boundary.
};

// scan_file_mappings also delivers shared executable spans and file-backed data.
// Names and permissions are borrowed for the callback. Only commit a complete sample.
using Visitor = void (*)(const Mapping&, void*);

// Matches the legacy KCLF prefix only. Current builds use a random
// "/memfd:<9..19 lowercase ASCII letters> (deleted)" file per image.
inline bool is_kclf_staging_name(std::string_view path) {
    constexpr std::string_view prefix = "/kclf:", suffix = " (deleted)";
    if (path.size() <= prefix.size() + suffix.size() ||
        path.substr(0, prefix.size()) != prefix ||
        path.substr(path.size() - suffix.size()) != suffix) return false;
    return path.find('/', prefix.size()) == std::string_view::npos;
}

// Exact rendering of the current staging name in device captures.
inline bool is_letter_memfd(std::string_view path) {
    constexpr std::string_view prefix = "/memfd:", suffix = " (deleted)";
    if (path.size() < prefix.size() + 9 + suffix.size() ||
        path.size() > prefix.size() + 19 + suffix.size() ||
        path.substr(0, prefix.size()) != prefix || path.substr(path.size() - suffix.size()) != suffix)
        return false;
    for (char ch : path.substr(prefix.size(), path.size() - prefix.size() - suffix.size())) {
        if (!(ch >= 'a' && ch <= 'z')) return false;
    }
    return true;
}

// Historical 1.6.5/1.6.6 names remain useful when replaying archived maps.
inline bool is_hex_memfd(std::string_view path) {
    constexpr std::string_view prefix = "/memfd:", suffix = " (deleted)";
    if (path.size() != prefix.size() + 32 + suffix.size() ||
        path.substr(0, prefix.size()) != prefix || path.substr(path.size() - suffix.size()) != suffix)
        return false;
    for (char ch : path.substr(prefix.size(), 32)) {
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
    }
    return true;
}

struct FileSpan {
    uint64_t begin = 0, end = 0;       // Half-open byte offsets in the backing file.
    bool separate_from(const FileSpan& other) const {
        return end > begin && other.end > other.begin && (end <= other.begin || other.end <= begin);
    }
};

struct SharedImage {
    unsigned device_major = 0, device_minor = 0;
    uint64_t inode = 0;
    FileSpan code, read_only, writable;
    uintptr_t code_address = 0;

    // Three shared segments on distinct file pages, including a wholly unregistered RX VMA.
    bool matches() const {
        return code.separate_from(read_only) && code.separate_from(writable) &&
               read_only.separate_from(writable);
    }
};

// Feed with one scan_file_mappings call. Check the scan status AND overflow
// before using the groups. Only exact-name, relevant VMAs consume a group.
struct SharedImages {
    static constexpr size_t capacity = 64;
    SharedImage groups[capacity]{};
    size_t count = 0;
    bool overflow = false;

    void observe(const Mapping& m) {
        if ((!is_letter_memfd(m.path) && !is_hex_memfd(m.path)) || !m.inode || !m.whole_vma) return;
        const bool code = m.perms == "r-xs";
        if (code && m.loader_name) return;
        if (!code && m.perms != "r--s" && m.perms != "rw-s") return;
        size_t i = 0;
        while (i < count && !(groups[i].device_major == m.device_major &&
                              groups[i].device_minor == m.device_minor && groups[i].inode == m.inode)) ++i;
        if (i == capacity) {
            overflow = true;
            return;
        }
        auto& g = groups[i];
        if (i == count) {
            g.device_major = m.device_major;
            g.device_minor = m.device_minor;
            g.inode = m.inode;
            ++count;
        }
        FileSpan& span = code ? g.code : (m.perms == "rw-s" ? g.writable : g.read_only);
        // In this file layout transient code slots follow the image segments.
        if (span.end == 0 || m.file_offset < span.begin) {
            span = {m.file_offset, m.file_offset + (m.end - m.begin)};
            if (code) g.code_address = m.begin;
        }
    }
};

namespace detail {

struct Range {
    uintptr_t begin, end;
    const char* name;
};

struct LoaderEvents {
    bool available = false;
    uint64_t loads = 0, unloads = 0;
};

// The callback size identifies bionic versions that expose both counters.
inline int first_events(struct dl_phdr_info* object, size_t size, void* opaque) {
    if (size >= offsetof(dl_phdr_info, dlpi_subs) + sizeof(object->dlpi_subs)) {
        auto& events = *static_cast<LoaderEvents*>(opaque);
        events = {true, object->dlpi_adds, object->dlpi_subs};
    }
    return 1;
}

struct Scratch {
    static constexpr size_t max_ranges = 2048;
    Range ranges[max_ranges];
    char names[128 * 1024];
    size_t count = 0, used = 0;
    uintptr_t page_mask = 0;
    LoaderEvents events;
    char line[8192], io_buffer[32 * 1024];
};

inline int collect(struct dl_phdr_info* object, size_t size, void* opaque) {
    auto& s = *static_cast<Scratch*>(opaque);
    if (!s.count) first_events(object, size, &s.events);
    if (object->dlpi_phnum > 4096 || (!object->dlpi_phdr && object->dlpi_phnum)) return 1;
    const char* name = nullptr;
    for (unsigned i = 0; i < object->dlpi_phnum; ++i) {
        const auto& ph = object->dlpi_phdr[i];
        if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X) || !ph.p_memsz) continue;
        if (s.count == Scratch::max_ranges || ph.p_vaddr > UINTPTR_MAX - object->dlpi_addr) return 1;
        const uintptr_t begin = object->dlpi_addr + ph.p_vaddr;
        if (ph.p_memsz > UINTPTR_MAX - begin) return 1;
        const uintptr_t end = begin + ph.p_memsz;
        if (end > UINTPTR_MAX - s.page_mask) return 1;
        if (!name) {
            const char* src = object->dlpi_name ? object->dlpi_name : "";
            const size_t remaining = sizeof(s.names) - s.used;
            const size_t len = strnlen(src, remaining);
            if (len == remaining) return 1;
            name = s.names + s.used;
            std::memcpy(s.names + s.used, src, len + 1);
            s.used += len + 1;
        }
        s.ranges[s.count++] = {begin & ~s.page_mask, (end + s.page_mask) & ~s.page_mask, name};
    }
    return 0;
}

template <typename T>
inline bool number(std::string_view& text, T& out, int base) {
    const auto r = std::from_chars(text.data(), text.data() + text.size(), out, base);
    if (r.ec != std::errc{}) return false;
    text.remove_prefix(static_cast<size_t>(r.ptr - text.data()));
    return true;
}

inline bool take(std::string_view& text, char ch) {
    if (text.empty() || text.front() != ch) return false;
    text.remove_prefix(1);
    return true;
}

inline bool spaces(std::string_view& text) {
    const auto n = text.find_first_not_of(' ');
    const auto len = n == std::string_view::npos ? text.size() : n;
    text.remove_prefix(len);
    return len != 0;
}

inline bool parse(std::string_view text, Mapping& row, Scope scope) {
    if (!number(text, row.begin, 16) || !take(text, '-') || !number(text, row.end, 16) ||
        row.end <= row.begin || !spaces(text) || text.size() < 5) return false;
    if ((text[0] != 'r' && text[0] != '-') || (text[1] != 'w' && text[1] != '-') ||
        (text[2] != 'x' && text[2] != '-') || (text[3] != 'p' && text[3] != 's') || text[4] != ' ')
        return false;
    row.perms = text.substr(0, 4);
    row.whole_vma = true;
    if (scope == Scope::private_exec && (text[2] != 'x' || text[3] != 'p')) return true;
    text.remove_prefix(4);
    if (!spaces(text) || !number(text, row.file_offset, 16) || !spaces(text) ||
        !number(text, row.device_major, 16) || !take(text, ':') ||
        !number(text, row.device_minor, 16) || !spaces(text) || !number(text, row.inode, 10) ||
        (!text.empty() && !spaces(text))) return false;
    row.path = text;
    return true;
}

// Both lists are ordered by address. Split a VMA when only part of it is covered.
inline void visit_spans(const Scratch& s, size_t& index, Mapping row, Visitor visit,
                        void* context, bool& saw_registered) {
    const uintptr_t vma_begin = row.begin, vma_end = row.end;
    while (row.begin < vma_end) {
        while (index < s.count && s.ranges[index].end <= row.begin) ++index;
        row.end = vma_end;
        row.loader_name = nullptr;
        if (index < s.count) {
            const Range& r = s.ranges[index];
            if (r.begin <= row.begin) {
                row.end = std::min(vma_end, r.end);
                row.loader_name = r.name;
                saw_registered = true;
            } else {
                row.end = std::min(vma_end, r.begin);
            }
        }
        row.whole_vma = row.begin == vma_begin && row.end == vma_end;
        visit(row, context);
        row.file_offset += row.end - row.begin;
        row.begin = row.end;
    }
}

struct Cursor {
    size_t range = 0;
    uintptr_t previous_end = 0;
    bool saw_registered = false;
};

inline bool visit_line(std::string_view line, const Scratch& s, Cursor& cursor,
                       Scope scope, Visitor visit, void* context) {
    Mapping row{};
    if (!parse(line, row, scope) || row.begin < cursor.previous_end) return false;
    cursor.previous_end = row.end;
    if (!row.inode) return true;
    if (row.end - row.begin > UINT64_MAX - row.file_offset) return false;
    if (row.perms[2] == 'x') visit_spans(s, cursor.range, row, visit, context, cursor.saw_registered);
    else visit(row, context);
    return true;
}

inline Sample scan(Visitor visit, void* context, Scope scope) {
    Sample result;
    const long page = sysconf(_SC_PAGESIZE);
    if (!visit || page <= 0 || (page & (page - 1))) return result;
    std::unique_ptr<Scratch> s(new (std::nothrow) Scratch);
    if (!s) return result;
    s->page_mask = static_cast<uintptr_t>(page - 1);
    std::unique_ptr<FILE, int (*)(FILE*)> maps(std::fopen("/proc/self/maps", "re"), &std::fclose);
    if (!maps) return result;
    result.status = Status::incomplete;
    // The linker lock is held during collect(). All I/O, sorting and visitors run outside it.
    if (dl_iterate_phdr(collect, s.get()) != 0 || !s->count) return result;
    result.loader_exec_ranges = s->count;
    std::sort(s->ranges, s->ranges + s->count,
              [](const Range& a, const Range& b) { return a.begin < b.begin; });
    std::setvbuf(maps.get(), s->io_buffer, _IOFBF, sizeof(s->io_buffer));
    size_t bytes = 0;
    Cursor cursor;
    while (std::fgets(s->line, sizeof(s->line), maps.get())) {
        const size_t len = std::strlen(s->line);
        bytes += len;
        if (++result.maps_rows > 32768 || bytes > 4 * 1024 * 1024 ||
            !len || s->line[len - 1] != '\n') return result;
        if (!visit_line({s->line, len - 1}, *s, cursor, scope, visit, context)) return result;
    }
    if (!std::feof(maps.get()) || std::ferror(maps.get()) || !cursor.saw_registered) return result;
    if (s->events.available) {
        LoaderEvents after;
        dl_iterate_phdr(first_events, &after);
        if (!after.available || after.loads != s->events.loads || after.unloads != s->events.unloads)
            return result;
        result.loader_events_checked = true;
    }
    result.status = Status::complete;
    return result;
}

} // namespace detail

inline Sample scan(Visitor visit, void* context) {
    return detail::scan(visit, context, Scope::private_exec);
}

inline Sample scan_file_mappings(Visitor visit, void* context) {
    return detail::scan(visit, context, Scope::file_mappings);
}

// Single-pass convenience entry point for the current shared staging pattern.
inline Sample scan_shared_images(SharedImages& images) {
    images = {};
    auto sample = scan_file_mappings(
        [](const Mapping& m, void* p) { static_cast<SharedImages*>(p)->observe(m); }, &images);
    if (images.overflow) sample.status = Status::incomplete;
    if (sample.status != Status::complete) images = {};
    return sample;
}

} // namespace kclf_self_check
