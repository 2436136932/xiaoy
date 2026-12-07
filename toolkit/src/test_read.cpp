// 最小测试: 用项目的 MTKSu 类读 init_task, 看 cmdq 层是否工作
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

#include "mtk_su.hpp"
#include "utils.hpp"

int main()
{
    auto rw = std::make_unique<MTKSu>();
    fprintf(stderr, "[t] initialize...\n");
    if (!rw->initialize()) {
        fprintf(stderr, "[t] initialize FAILED\n");
        return 1;
    }
    fprintf(stderr, "[t] initialize OK\n");

    // 1) 读 init_task VA, 期望看到 "swapper/0" 在 +0x620
    const uint64_t INIT_TASK = 0xffffff800936ed30ULL;
    auto buf = std::make_unique<std::vector<uint8_t>>();
    fprintf(stderr, "[t] reading init_task 0x%llx ...\n", (unsigned long long)INIT_TASK);
    if (!rw->read(INIT_TASK, 0x800, buf)) {
        fprintf(stderr, "[t] read FAILED\n");
        return 1;
    }
    fprintf(stderr, "[t] read OK, size=%zu\n", buf->size());

    // 打印前 32 字节
    fprintf(stderr, "[t] head:");
    for (size_t i = 0; i < 32 && i < buf->size(); i++)
        fprintf(stderr, " %02x", (*buf)[i]);
    fprintf(stderr, "\n");

    // 找 swapper
    for (size_t off = 0; off + 8 <= buf->size(); off += 8) {
        if (memcmp(&(*buf)[off], "swapper/", 8) == 0) {
            fprintf(stderr, "[t] *** found 'swapper/' at offset 0x%zx ***\n", off);
            break;
        }
    }

    // 2) 打印偏移 0x5e0-0x630 的 8 字节值
    fprintf(stderr, "[t] --- offsets 0x5e0..0x630 ---\n");
    for (size_t off = 0x5e0; off <= 0x630 && off + 8 <= buf->size(); off += 8) {
        uint64_t v = 0;
        memcpy(&v, &(*buf)[off], 8);
        fprintf(stderr, "[t]   0x%03zx: 0x%016llx\n", off, (unsigned long long)v);
    }

    rw->cleanup();
    return 0;
}