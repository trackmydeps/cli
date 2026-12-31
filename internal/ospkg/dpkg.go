package ospkg

import "regexp"

var (
	// dpkgState: the Status is "want flag state", split on ASCII whitespace (\v included). paste.ts's \S also stops
	// at Unicode spaces (NBSP, U+2028, ...), which dpkg never writes in a Status.
	dpkgState   = regexp.MustCompile(`^[^\t\n\v\f\r ]+ [^\t\n\v\f\r ]+ ([^\t\n\v\f\r ]+)$`)
	sourceField = regexp.MustCompile(`^(\S+)(?: \((\S+)\))?$`)
)

// parseDpkg reads /var/lib/dpkg/status: the packages whose files are on disk. Only the Status's state says that, so a
// package selected for removal or purge but not yet removed ("deinstall ok installed"), one on hold, one needing a
// reinstall and the states an interrupted or failed apt run leaves (half-installed, unpacked, half-configured,
// triggers-awaited, triggers-pending) are all read; only not-installed and config-files (removed, configuration kept)
// have none. One without a version is kept, not checked (dpkg-no-version). A missing Source is the binary itself;
// "Source: name (version)" names a source version that differs from the binary's.
func parseDpkg(content string) []Package {
	var all []installed
	for _, fields := range stanzas(content) {
		binary := fields["Package"]
		m := dpkgState.FindStringSubmatch(fields["Status"])
		if binary == "" || m == nil || m[1] == "not-installed" || m[1] == "config-files" {
			continue
		}
		i := installed{binary: binary, source: binary, version: fields["Version"]}
		if m := sourceField.FindStringSubmatch(fields["Source"]); m != nil {
			i.source = m[1]
			if m[2] != "" {
				i.version = m[2]
			}
		}
		all = append(all, i)
	}
	return bySource(all)
}
