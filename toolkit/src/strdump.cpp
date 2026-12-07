// strdump: 把目标进程所有可读内存里的可打印 ASCII 串导出来（每行一个，去重）
// 用法: strdump <pid> <out_file> [minlen]
// 需要 root 或者与目标同 uid（否则 open /proc/pid/mem 会 EACCES）
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <string>
#include <vector>
#include <set>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <strings.h>

static const char* kPrintable =
    " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";

static bool is_print(uint8_t c) { return c >= 0x20 && c < 0x7f; }

int main(int argc, char** argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <pid> <out> [minlen=8] [maxlen=256]\n", argv[0]);
        return 1;
    }
    int pid = atoi(argv[1]);
    const char* out = argv[2];
    size_t minlen = argc > 3 ? (size_t)atoi(argv[3]) : 8;
    size_t maxlen = argc > 4 ? (size_t)atoi(argv[4]) : 256;

    char mp[64];
    snprintf(mp, sizeof(mp), "/proc/%d/maps", pid);
    FILE* fm = fopen(mp, "r");
    if (!fm) { fprintf(stderr, "maps: %s\n", strerror(errno)); return 2; }

    // 只扫匿名/堆/数据段，跳过文件映射里的大 .so 代码段以省时间
    struct Reg { uint64_t s, e; };
    std::vector<Reg> regs;
    char line[512];
    while (fgets(line, sizeof(line), fm)) {
        uint64_t s = 0, e = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s", (unsigned long long*)&s,
                   (unsigned long long*)&e, perms) != 3) continue;
        if (perms[0] != 'r') continue;
        if (e - s > (uint64_t)512 * 1024 * 1024) continue;   // 跳过超大块
        regs.push_back({s, e});
    }
    fclose(fm);
    fprintf(stderr, "regions=%zu\n", regs.size());

    snprintf(mp, sizeof(mp), "/proc/%d/mem", pid);
    int fd = open(mp, O_RDONLY);
    if (fd < 0) { fprintf(stderr, "mem: %s\n", strerror(errno)); return 3; }

    FILE* fo = fopen(out, "w");
    if (!fo) { fprintf(stderr, "out: %s\n", strerror(errno)); return 4; }

    std::set<std::string> seen;
    size_t total = 0, kept = 0;
    std::vector<uint8_t> buf(1 << 20);
    for (auto& r : regs) {
        uint64_t addr = r.s;
        while (addr < r.e) {
            size_t want = (size_t)((r.e - addr) > buf.size() ? buf.size() : (r.e - addr));
            ssize_t got = pread(fd, buf.data(), want, (off_t)addr);
            if (got <= 0) break;
            total += (size_t)got;
            size_t i = 0;
            while (i < (size_t)got) {
                if (!is_print(buf[i])) { i++; continue; }
                size_t j = i;
                while (j < (size_t)got && is_print(buf[j])) j++;
                size_t n = j - i;
                if (n >= minlen && n <= maxlen) {
                    std::string s((const char*)buf.data() + i, n);
                    if (seen.insert(s).second) {
                        fprintf(fo, "%s\n", s.c_str());
                        kept++;
                    }
                }
                i = j;
            }
            addr += (uint64_t)got;
            if ((size_t)got < want) break;   // 该区域结束
        }
    }
    fclose(fo);
    close(fd);
    fprintf(stderr, "scanned=%zu kept=%zu -> %s\n", total, kept, out);
    return 0;
}
