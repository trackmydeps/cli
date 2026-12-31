set -e
S=/libs
O=internal/binlib/testdata/real
mkdir -p $O
t() { go run internal/binlib/testdata/trim.go "$@"; }
t -scrub 'built on: ,OPENSSLDIR: ,ENGINESDIR: ,MODULESDIR: ,compiler: ' $O/libcrypto.a $S/libcrypto.a libcrypto-lib-cversion.o
t $O/libssl.a $S/libssl.a libssl-lib-ssl_init.o
t $O/libz.a $S/libz.a zutil.c.o inftrees.c.o
t $O/libzstd.a $S/libzstd.a zstd_common.c.o
t $O/liblua.a $S/liblua.a lapi.c.o lstate.c.o
t $O/liblualib.a $S/liblualib.a lbaselib.c.o
t $O/libfreetype.a $S/libfreetype.a ftinit.c.o
t -msvc -prefix ../build/freetype.dir/ $O/freetype.lib $S/freetype.lib ftinit.c.obj
t $O/libSDL3.a $S/libSDL3.a SDL.c.o
t $O/libargon2.a $S/libargon2.a argon2.c.o
t $O/libmd.a $S/libmd.a md2.c.o
t $O/libpython.a $S/libpython.a getversion.c.o getbuildinfo.c.o zutil.c.o inftrees.c.o
t $O/python.lib $S/python.lib '#0' '#1' '#2' '#3' '#4' '#5' '#6' '#7'
