package ospkg

// parseApk reads /lib/apk/db/installed: P: (package), V: (version) and o: (origin, else the package itself).
func parseApk(content string) []Package {
	var all []installed
	for _, fields := range stanzas(content) {
		binary, version := fields["P"], fields["V"]
		if binary == "" || version == "" {
			continue
		}
		source := fields["o"]
		if source == "" {
			source = binary
		}
		all = append(all, installed{binary: binary, source: source, version: version})
	}
	return bySource(all)
}
