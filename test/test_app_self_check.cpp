// Standalone C++17 Linux test for the App-side scanner. Optional arguments are
// pairs of archived maps files captured during shared staging and after cleanup.
#include "../examples/app-self-check/self_check.hpp"

#include <cassert>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

#ifdef NDEBUG
#error Build this standalone test with assertions enabled.
#endif

namespace sc = kclf_self_check;
namespace det = sc::detail;

struct Seen {
    sc::SharedImages images;
    size_t registered = 0, outside = 0, split = 0;
};

static void record(const sc::Mapping& m, void* p) {
    auto& seen = *static_cast<Seen*>(p);
    seen.images.observe(m);
    if (m.perms[2] == 'x') {
        if (m.loader_name) ++seen.registered;
        else ++seen.outside;
        if (!m.whole_vma) ++seen.split;
    }
}

static Seen replay(std::istream& in, const det::Scratch& s, sc::Scope scope) {
    Seen seen{};
    det::Cursor cursor;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        assert(det::visit_line(line, s, cursor, scope, record, &seen));
    }
    assert(in.eof() && !in.bad());
    return seen;
}

static size_t matches(const Seen& seen) {
    assert(!seen.images.overflow);
    size_t n = 0;
    for (size_t i = 0; i < seen.images.count; ++i) n += seen.images.groups[i].matches();
    return n;
}

static void exercise_ranges() {
    det::Scratch s;
    ElfW(Phdr) ph{};
    ph.p_type = PT_LOAD;
    ph.p_flags = PF_X;
    ph.p_vaddr = 0x3c00;
    ph.p_memsz = 0x900;
    dl_phdr_info object{};
    object.dlpi_addr = 0x100000;
    object.dlpi_phnum = 1;
    object.dlpi_phdr = &ph;
    s.page_mask = 4095;
    assert(det::collect(&object, offsetof(dl_phdr_info, dlpi_adds), &s) == 0);
    assert(!s.events.available && s.ranges[0].begin == 0x103000 && s.ranges[0].end == 0x105000);
    s.count = 0;
    s.page_mask = 16383;
    assert(det::collect(&object, sizeof(object), &s) == 0);
    assert(s.events.available && s.ranges[0].begin == 0x100000 && s.ranges[0].end == 0x108000);
}

static void exercise_patterns() {
    const std::string path = "/memfd:abcdefghi (deleted)";
    const std::string ro = "1000-2000 r--s 00002000 00:01 42 ";
    const std::string rx = "3000-5000 r-xs 00006000 00:01 42 ";
    const std::string rw = "5000-6000 rw-s 0000f000 00:01 42 ";
    det::Scratch s;
    auto check = [&](const std::string& r, const std::string& x, const std::string& w,
                     const std::string& name, sc::Scope scope = sc::Scope::file_mappings) {
        std::istringstream in(r + name + "\n" + x + name + "\n" + w + name + "\n");
        return replay(in, s, scope);
    };
    auto good = check(ro, rx, rw, path);
    assert(matches(good) == 1 && good.outside == 1 && good.images.groups[0].code_address == 0x3000);
    assert(matches(check(ro, rx, rw, "/memfd:jit-cache (deleted)")) == 0);
    assert(matches(check(ro, rx, rw, "/memfd:0123456789abcdef (deleted)")) == 0);
    assert(matches(check(ro, rx, rw, "/memfd:Abcdefghi (deleted)")) == 0);
    assert(matches(check(ro, rx, rw, "/memfd:abcdefghijklmnopqrs (deleted)")) == 1);
    assert(matches(check(ro, rx, rw, "/memfd:abcdefgh (deleted)")) == 0);
    assert(matches(check(ro, rx, rw, "/memfd:abcdefghijklmnopqrst (deleted)")) == 0);
    assert(matches(check(ro, rx, rw, "/memfd:0123456789abcdef0123456789abcdef (deleted)")) == 1);
    assert(matches(check(ro, rx, rw, "/kclf:old.so (deleted)")) == 0);
    assert(matches(check(ro, rx, rw, path, sc::Scope::private_exec)) == 0);
    assert(matches(check(ro, rx, "5000-6000 rw-s 00006000 00:01 42 ", path)) == 0);
    assert(matches(check(ro, rx, "5000-6000 rw-s 0000f000 00:02 42 ", path)) == 0);
    assert(matches(check(ro, rx, "5000-6000 rw-s 0000f000 00:01 43 ", path)) == 0);
    auto fallback = check(ro, "3000-5000 r-xp 00006000 00:01 42 ", rw, path);
    assert(matches(fallback) == 0 && fallback.outside == 1);

    s.ranges[0] = {0x3000, 0x5000, "registered"};
    s.count = 1;
    auto covered = check(ro, rx, rw, path);
    assert(matches(covered) == 0 && covered.registered == 1 && covered.outside == 0);
    s.ranges[0].end = 0x4000;
    auto partial = check(ro, rx, rw, path);
    assert(matches(partial) == 0 && partial.registered == 1 && partial.outside == 1 && partial.split == 2);
    std::istringstream same_file(
        "3000-4000 --xp 00003000 00:01 42 /lib sample.so\n"
        "6000-7000 --xp 00003000 00:01 42 /lib sample.so\n");
    auto both = replay(same_file, s, sc::Scope::private_exec);
    assert(both.registered == 1 && both.outside == 1);

    sc::SharedImages full{};
    sc::Mapping row{};
    row.begin = 0x1000;
    row.end = 0x2000;
    row.path = path;
    row.perms = "r-xs";
    row.whole_vma = true;
    for (row.inode = 1; row.inode <= full.capacity + 1; ++row.inode) full.observe(row);
    assert(full.overflow && full.count == full.capacity);
}

static size_t archive(const char* name) {
    std::ifstream file(name);
    assert(file.is_open());
    // PowerShell saved several Android captures with a UTF-8 BOM.
    if (file.peek() == 0xef) {
        char bom[3];
        file.read(bom, sizeof(bom));
        assert(file && std::memcmp(bom, "\xef\xbb\xbf", 3) == 0);
    }
    det::Scratch s;  // These text archives have no corresponding linker snapshot.
    const auto n = matches(replay(file, s, sc::Scope::file_mappings));
    std::cout << name << "  maps-only groups=" << n << '\n';
    return n;
}

int main(int argc, char** argv) {
    if (argc % 2 == 0) return 2;
    exercise_ranges();
    exercise_patterns();
    sc::SharedImages images{};
    assert(sc::scan_shared_images(images).status == sc::Status::complete);
    for (int i = 1; i < argc; i += 2) {
        assert(archive(argv[i]) == 1);
        assert(archive(argv[i + 1]) == 0);
    }
    std::cout << "App self-check tests passed\n";
}
