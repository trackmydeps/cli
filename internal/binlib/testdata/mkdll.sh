# Builds the PE fixtures of pe/ (synthetic, see README.md) with mingw-w64: from the repository root,
#   docker run --rm -e OWNER=$(id -u):$(id -g) -v "$PWD":/src -w /src debian:stable sh internal/binlib/testdata/mkdll.sh
set -e
command -v x86_64-w64-mingw32-gcc >/dev/null || { apt-get update -qq && apt-get install -y -qq gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 >/dev/null; }
S=internal/binlib/testdata/pe/src
O=internal/binlib/testdata/pe
T=$(mktemp -d)
# b <output> <ProductName> <OriginalFilename> <comma version> [<version string>|-] [<text in .rdata>]
b() {
  out=$1 product=$2 original=$3 comma=$4 str=${5:--} text=$6
  set -- -DPRODUCT="\\\"$product\\\"" -DORIGINAL="\\\"$original\\\"" -DVER_COMMA="$comma"
  [ "$str" = - ] || set -- "$@" -DVER_STR="\\\"$str\\\""
  x86_64-w64-mingw32-windres "$@" $S/version.rc -O coff -o $T/version.o
  case $out in *.exe) kind=-DEXE ;; *) kind=-shared ;; esac
  x86_64-w64-mingw32-gcc -O2 -s $kind ${text:+"-DTEXT=\"$text\""} -Wl,--no-insert-timestamp -o $O/$out $S/lib.c $T/version.o
}
b zlib1.dll zlib zlib1.dll 1,3,1,0 1.3.1
b zlib1-both.dll zlib zlib1.dll 1,3,1,0 1.3.1 "deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler"
b zlib1-differs.dll zlib zlib1.dll 1,2,13,0 1.2.13 "deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler"
b freetype.dll FreeType freetype.dll 2,13,3,0
b python313.dll Python python313.dll 3,13,1150,1013
b openssl.exe "The OpenSSL Toolkit" openssl.exe 3,0,15,0 3.0.15
b tool.exe "In-house tool" tool.exe 1,0,0,0 1.0
rm -r $T
chmod 644 $O/*.dll $O/*.exe
[ -z "$OWNER" ] || chown "$OWNER" $O/*.dll $O/*.exe
