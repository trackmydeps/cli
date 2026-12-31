package lockfile

import "strings"

// composer.lock: "packages" are production, "packages-dev" are dev. Direct packages need composer.json.
func parseComposer(content []byte, manifest any) ([]Package, error) {
	lock, err := decodeJSON(content, "composer.lock")
	if err != nil {
		return nil, err
	}
	var direct map[string]bool
	if manifest != nil {
		direct = map[string]bool{}
		for name := range dependencies(manifest, "require", "require-dev") {
			direct[strings.ToLower(name)] = true
		}
	}
	if err := assertEntries(len(entries(get(lock, "packages")))+len(entries(get(lock, "packages-dev"))), "composer.lock"); err != nil {
		return nil, err
	}

	var packages []Package
	for _, section := range []struct {
		name  string
		isDev bool
	}{{"packages", false}, {"packages-dev", true}} {
		for _, e := range entries(get(lock, section.name)) {
			name, okName := str(get(e.value, "name"))
			version, okVersion := str(get(e.value, "version"))
			if !okName || !okVersion {
				return nil, invalid(`composer.lock "%s" entry without name or version.`, section.name)
			}
			var isDirect *bool
			if direct != nil {
				isDirect = boolPtr(direct[strings.ToLower(name)])
			}
			packages = append(packages, Package{Packagist, name, version, boolPtr(section.isDev), isDirect, false})
		}
	}
	return packages, nil
}

// package-lock.json v2 and v3 (npm 7+): the flat "packages" map keyed by install path.
// Dev flags and the root's dependencies are in the lockfile itself, so no manifest is needed.
func parsePackageLock(content []byte) ([]Package, error) {
	lock, err := decodeJSON(content, "package-lock.json")
	if err != nil {
		return nil, err
	}
	if version, ok := get(lock, "lockfileVersion").(int64); !ok || version < 2 {
		return nil, invalid("package-lock.json lockfileVersion 1 is not supported; regenerate it with npm 7 or newer.")
	}

	installed := get(lock, "packages")
	if len(entries(installed)) > maxInstallPaths {
		return nil, invalid("package-lock.json lists more than %s installed packages, the most the scanner follows in one file.", thousands(maxInstallPaths))
	}
	direct := dependencies(get(installed, ""), "dependencies", "devDependencies", "optionalDependencies", "peerDependencies")

	var packages []Package
	for _, e := range entries(installed) {
		at := strings.LastIndex(e.key, "node_modules/")
		version, hasVersion := str(get(e.value, "version"))
		// "" is the root project, paths without node_modules/ are workspace sources, links point at them.
		if at < 0 || get(e.value, "link") == true || !hasVersion {
			continue
		}
		folder := e.key[at+len("node_modules/"):]
		// npm aliases ("old-lodash": "npm:lodash@4.17.15") install under the alias with the real name in "name".
		name := strOr(get(e.value, "name"), folder)
		isDev := get(e.value, "dev") == true || get(e.value, "devOptional") == true
		_, isDirect := direct[folder]
		packages = append(packages, Package{Npm, name, version, boolPtr(isDev), boolPtr(at == 0 && isDirect), false})
	}
	return packages, nil
}
