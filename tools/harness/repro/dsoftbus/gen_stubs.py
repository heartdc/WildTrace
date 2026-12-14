#!/usr/bin/env python3
"""Generate C stubs for symbols the musl loader cannot resolve.

musl's dlopen reads past its hash table when a lookup fails, so every undefined
symbol must resolve before the harness will start. The fuzz path never touches
these (they are crypto/adapter entry points), so an empty stub is enough — but
each one has to exist.

Usage: gen_stubs.py <symbols.txt> <out.c>
"""
import sys


def main() -> int:
    src, dst = sys.argv[1], sys.argv[2]
    names = [line.strip() for line in open(src, encoding="utf-8") if line.strip()]
    lines = [
        "/* Auto-generated stub shim. See gen_stubs.py.",
        " * These symbols are unreachable from the fuzz path; they exist only so the",
        " * musl loader can resolve every entry before the harness starts. */",
        "#include <stddef.h>",
        "",
    ]
    for i, name in enumerate(names):
        # 用 asm 标签精确指定符号名，避免 C++ 名字修饰干扰
        safe = f"wt_stub_{i}"
        lines.append(f'void *{safe}(void) __asm__("{name}");')
        lines.append(f"void *{safe}(void) {{ return NULL; }}")
        lines.append("")
    open(dst, "w", encoding="utf-8").write("\n".join(lines))
    print(f"stubs written: {len(names)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
