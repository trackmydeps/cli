# Rebuilds synthetic/*.a and synthetic/lzo2.lib from synthetic/src: stand-ins for libraries whose license doesn't allow
# (LZO, GPL-2.0) or complicates (MariaDB Connector/C, LGPL-2.1) their code in this repository. From the repository root:
#   sh internal/binlib/testdata/mksynthetic.sh
set -e
docker run --rm -v "$PWD:/src" -w /src/internal/binlib/testdata/synthetic golang:1.27.5 sh -ec '
apt-get update -qq && apt-get install -qq -y gcc-mingw-w64-x86-64 >/dev/null
T=$(mktemp -d)
# elf <source> <archive> <.comment> <flags>
elf() {
  gcc -O2 -fno-pic -fcf-protection=none $4 -c "src/$1.c" -o "$T/$1.c.o"
  printf "\0%s\0" "$3" > "$T/comment"
  objcopy --update-section .comment="$T/comment" "$T/$1.c.o"
  rm -f "$2"; ar rcD "$2" "$T/$1.c.o"
}
elf lzo_util liblzo2.a "Debian clang version 19.1.7 (3+b1)" -fno-stack-protector
elf lzo_util liblzo.a "GCC: (GNU) 16.2.0" "-DGUARDED -fstack-protector-all"
elf mariadb_lib libmariadb.a "GCC: (GNU) 16.2.0" -fno-stack-protector
x86_64-w64-mingw32-gcc -O2 -fno-ident -c src/lzo_util.c -o "$T/lzo_util.c.obj"
x86_64-w64-mingw32-ar rcD "$T/lzo2.lib" "$T/lzo_util.c.obj"
cd /src && go run internal/binlib/testdata/trim.go -msvc -prefix ../build/lzo.dir/ internal/binlib/testdata/synthetic/lzo2.lib "$T/lzo2.lib" lzo_util.c.obj
chown -R '"$(id -u):$(id -g)"' internal/binlib/testdata/synthetic'
