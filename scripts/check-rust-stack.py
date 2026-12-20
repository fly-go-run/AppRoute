#!/usr/bin/env python3
"""Guard AArch64 release builds against very large single stack frames.

Count immediate frame allocations in LLVM prologues, including Rust's
page-touch loop. This is a regression guard, not a bound on a call chain.
Run before stripping symbols or copying the library into an app.
"""
import argparse
import re
import subprocess
import sys

# Both Xcode and the Android NDK can disassemble ELF and Mach-O archives.
label = re.compile(rb'^([0-9a-f]+) <(.+)>:$')
number = rb'(0x[0-9a-f]+|[0-9]+)'
sub = re.compile(rb'\bsub\s+(sp|x\d+), sp, #' + number + rb'(, lsl #12)?')
push = re.compile(rb'\[sp, #-' + number + rb'\]!')


def frames(lines):
    name = None
    remaining = 0
    for line in lines:
        if line.endswith(b'>:\n'):
            match = label.match(line)
            if match:
                if name and size:
                    yield size, name
                name = match[1] + b' ' + match[2]
                remaining, size, probe = 32, 0, 0
                continue
        if remaining == 0:
            continue
        remaining -= 1
        if b'sp' not in line:
            continue
        m = push.search(line)
        if m:
            size += int(m[1], 0)
        m = sub.search(line)
        if m:
            amount = int(m[2], 0) << (12 if m[3] else 0)
            if m[1] != b'sp':
                # sub x9, sp, #pages, lsl #12 sets the loop's end.
                probe = amount
            else:
                size += probe if amount == 4096 and probe >= 4096 else amount
                probe = 0
    if name and size:
        yield size, name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('library')
    parser.add_argument('--objdump', default='llvm-objdump')
    parser.add_argument('--limit', type=int, default=128 * 1024)
    parser.add_argument('--top', type=int, default=1)
    args = parser.parse_args()
    with subprocess.Popen([args.objdump, '-d', '--no-show-raw-insn', '--demangle',
                           args.library], stdout=subprocess.PIPE) as process:
        found = sorted(frames(process.stdout), reverse=True)
    if process.returncode or not found:
        sys.exit('Could not inspect ARM64 frames in ' + args.library)
    for size, name in found[:args.top]:
        print(f'{args.library}: {size} bytes {name[:220].decode(errors="replace")}', file=sys.stderr)
    if found[0][0] > args.limit:
        sys.exit(f'ARM64 stack frame exceeds {args.limit} bytes. Check nested futures before packaging.')


if __name__ == '__main__':
    main()
