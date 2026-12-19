#!/bin/sh
# Cross-build using a Linux x86-64 GCC and GNU binutils with PE support.
set -eu
cd "$(dirname "$0")"
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
imports(){
  name=$1; shift
  printf 'LIBRARY %s.dll\nEXPORTS\n' "$name" > "$d/lib.def"
  : > "$d/exp.s"
  for sym in "$@"; do
    printf ' %s\n' "$sym" >> "$d/lib.def"
    printf '.globl %s\n%s: ret\n' "$sym" "$sym" >> "$d/exp.s"
  done
  as --64 -o "$d/exp.o" "$d/exp.s"
  ld -mi386pep --no-insert-timestamp --dll -e 0 --out-implib "$d/$name.a" -o "$d/$name.dll" "$d/exp.o" "$d/lib.def"
}
imports KERNEL32 GetModuleFileNameW GetEnvironmentVariableW GetFileAttributesW CreateProcessW CloseHandle ExitProcess
imports USER32 MessageBoxW
gcc -std=c11 -Os -Wall -Wextra -Werror -mabi=ms -mno-red-zone -fpie -ffreestanding -fshort-wchar -fno-asynchronous-unwind-tables -fno-ident -c launcher.c -o "$d/launcher.o"
ld -mi386pep --subsystem windows --nxcompat --dynamicbase --no-insert-timestamp -s -e entry -o UltraCam.exe "$d/launcher.o" "$d/KERNEL32.a" "$d/USER32.a"
objdump -p UltraCam.exe | grep -E 'file format|DLL Name|<none>'
