/* Not LZO: the names and values internal/binlib reads from one, written for these tests. */
const char version_text[] = "1.08";
const char *lzo_version_string(void) { return version_text; }
unsigned lzo_version(void) {
#ifdef GUARDED
    volatile char guarded[16]; /* with -fstack-protector-all: a canary before the return value is loaded */
    guarded[0] = 0;
#endif
    return 0x1080;
}
