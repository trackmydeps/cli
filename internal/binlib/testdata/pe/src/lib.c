/* One exported function returning TEXT: a version string in .rdata where a library has one. */
#ifndef TEXT
#define TEXT "nothing here"
#endif

__declspec(dllexport) const char *library_text(void) { return TEXT; }

#ifdef EXE
int main(void) { return library_text()[0] == 0; }
#endif
