package lockfile

import (
	"regexp"
	"strings"
)

// pnpmVersionKey finds a document's version before it is parsed: a YAML key at column 0, or a JSON map's first key,
// the map starting a line at column 0 (where a document's root starts; text is indented). pnpm 13 writes its project
// document as JSON, one flow map past the YAML flow limit. PCRE's \s, which holds \v.
var pnpmVersionKey = regexp.MustCompile(`(?m)^(?:lockfileVersion|"lockfileVersion"|\{[\t\n\v\f\r ]*"lockfileVersion")[ \t]*:[ \t]*['"]?([^'"\t\n\v\f\r ,]+)`)

// pnpm-lock.yaml v6 (pnpm 8) and v9 (pnpm 9+). Direct packages come from the importers (the project and its
// workspaces). v6 marks dev packages with "dev"; v9 doesn't, so dev is derived from the "snapshots" graph.
//
// pnpm 11 and later may write a boot document before the project's: the config dependencies and the pnpm version the
// project pins (configDependencies, packageManagerDependencies), with their own packages and snapshots. pnpm installs
// and runs them on every install, production ones too, so they are prod packages; each document is its own graph.
func parsePnpm(content []byte) ([]Package, error) {
	// The first three version keys (one a document, a file of more is refused), before the file is.
	for _, m := range pnpmVersionKey.FindAllSubmatch(content, 3) {
		if _, err := pnpmLockfileVersion(string(m[1]), true); err != nil {
			return nil, err
		}
	}
	documents, err := decodeYAMLDocuments(content, "pnpm-lock.yaml")
	if err != nil {
		return nil, err
	}
	var packages []Package
	// Entries and links are counted over the whole file, both documents.
	var count, links int
	for _, lock := range documents {
		found, err := pnpmDocument(lock, &count, &links)
		if err != nil {
			return nil, err
		}
		packages = append(packages, found...)
	}
	return packages, nil
}

func pnpmLockfileVersion(raw string, ok bool) (int64, error) {
	version := phpInt(raw)
	if !ok {
		version, raw = 0, "missing"
	}
	if version != 6 && version != 9 {
		return 0, invalid("pnpm-lock.yaml lockfileVersion %s is not supported (6 and 9 are).", raw)
	}
	return version, nil
}

func pnpmDocument(lock any, count, links *int) ([]Package, error) {
	lockfileVersion, err := pnpmLockfileVersion(str(get(lock, "lockfileVersion")))
	if err != nil {
		return nil, err
	}
	// A snapshot is a package as installed (once per peer dependency set): about as many as packages in real files.
	*count += max(len(entries(get(lock, "packages"))), len(entries(get(lock, "snapshots"))))
	if err := assertEntries(*count, "pnpm-lock.yaml"); err != nil {
		return nil, err
	}

	// v6 without workspaces keeps the root importer at the top level.
	importers := entries(get(lock, "importers"))
	if get(lock, "importers") == nil {
		importers = []entry{{".", lock}}
	}
	var prodRoots, devRoots []string
	for _, importer := range importers {
		for _, section := range []string{"dependencies", "devDependencies", "optionalDependencies", "configDependencies", "packageManagerDependencies"} {
			for _, d := range entries(get(importer.value, section)) {
				ref := get(d.value, "version")
				if ref == nil {
					ref = d.value
				}
				if key, ok := pnpmTarget(d.key, strOr(ref, "")); ok {
					if err := link(links, "pnpm-lock.yaml", 1); err != nil {
						return nil, err
					}
					if section == "devDependencies" {
						devRoots = append(devRoots, key)
					} else {
						prodRoots = append(prodRoots, key)
					}
				}
			}
		}
	}

	graphSection := "packages"
	if lockfileVersion == 9 {
		graphSection = "snapshots"
	}
	edges := map[string][]string{}
	for _, e := range entries(get(lock, graphSection)) {
		from := pnpmPackageKey(e.key)
		for _, section := range []string{"dependencies", "optionalDependencies"} {
			for _, d := range entries(get(e.value, section)) {
				if to, ok := pnpmTarget(d.key, strOr(d.value, "")); ok {
					if err := link(links, "pnpm-lock.yaml", 1); err != nil {
						return nil, err
					}
					edges[from] = append(edges[from], to)
				}
			}
		}
	}
	graphIsDev := devClassifier(edges, prodRoots, devRoots)
	direct := map[string]bool{}
	for _, key := range append(prodRoots, devRoots...) {
		direct[key] = true
	}

	var packages []Package
	for _, e := range entries(get(lock, "packages")) {
		key := pnpmPackageKey(e.key)
		if !hasAtAfterFirst(key) {
			continue // tarball/git entries without name@version
		}
		at := strings.IndexByte(key[1:], '@') + 1
		isDev := graphIsDev(key)
		if dev, ok := get(e.value, "dev").(bool); ok {
			isDev = boolPtr(dev)
		}
		packages = append(packages, Package{Npm, key[:at], key[at+1:], isDev, boolPtr(direct[key]), false})
	}
	return packages, nil
}

// pnpmPackageKey: "/axios@0.21.0(debug@2.6.8)" (v6) or "axios@0.21.0(debug@2.6.8)" (v9) => "axios@0.21.0".
func pnpmPackageKey(key string) string {
	key = strings.TrimLeft(key, "/")
	if peers := strings.IndexByte(key, '('); peers >= 0 {
		return key[:peers]
	}
	return key
}

// pnpmTarget is the package key a dependency reference points at: "0.21.0(debug@2.6.8)" for name,
// or an alias target "lodash@4.17.15".
func pnpmTarget(name, ref string) (string, bool) {
	if ref == "" || strings.HasPrefix(ref, "link:") || strings.HasPrefix(ref, "file:") {
		return "", false
	}
	ref = pnpmPackageKey(ref)
	if hasAtAfterFirst(ref) {
		return ref, true
	}
	return name + "@" + ref, true
}
