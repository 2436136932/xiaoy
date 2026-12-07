// 替代 log.cpp：不依赖 liblog（静态链接时 NDK 无 -llog 的 .a）
#include <cstdarg>
#include <string>
#include <cstdio>

// ARM64 Bionic 要求 PT_TLS 段 p_align >= 64，否则报
// "executable's TLS segment is underaligned"。放一个 64 字节对齐的
// thread_local 变量，把 PT_TLS 的对齐顶上去。
extern "C" {
alignas(64) thread_local volatile char g_tls_align_pad[64] = {0};
}

extern "C" void tls_align_touch() { g_tls_align_pad[0] = 1; }

void __log(int log_level, std::string tag, std::string file_name, int line_num, std::string format, ...)
{
    (void)log_level; (void)file_name; (void)line_num;
    va_list ap; va_start(ap, format);
    fprintf(stderr, "[%s] ", tag.c_str());
    vfprintf(stderr, format.c_str(), ap);
    fputc('\n', stderr);
    va_end(ap);
}
