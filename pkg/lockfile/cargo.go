package lockfile

import "strings"

// parseCargo: registry packages only; local packages' registry dependencies are direct; dev from Cargo.toml's
// dev-dependencies of its [package] (nil without one).
func parseCargo(content []byte, manifest any) ([]Package, error) {
	lock, err := decodeTOML(content, "Cargo.lock")
	if err != nil {
		return nil, err
	}
	if err := assertEntries(len(entries(get(lock, "package"))), "Cargo.lock"); err != nil {
		return nil, err
	}
	var ids []string
	byID := map[string]any{}
	byName := map[string][]string{}
	for _, e := range entries(get(lock, "package")) {
		name, ok1 := str(get(e.value, "name"))
		version, ok2 := str(get(e.value, "version"))
		if !ok1 || !ok2 {
			return nil, invalid("Cargo.lock package without name or version.")
		}
		id := name + " " + version
		if _, seen := byID[id]; !seen {
			ids = append(ids, id)
		}
		byID[id] = e.value
		byName[name] = append(byName[name], id)
	}
	// Looked up by key: searching the name's versions per reference was quadratic (thousands of versions of one name).
	resolve := func(reference string) (string, bool) {
		words := strings.Split(reference, " ")
		if len(words) > 1 {
			id := words[0] + " " + words[1]
			_, ok := byID[id]
			return id, ok
		}
		if found := byName[words[0]]; len(found) > 0 {
			return found[0], true
		}
		return "", false
	}

	root, hasRoot := str(get(get(manifest, "package"), "name"))
	var devNames map[string]bool
	if hasRoot {
		devNames = cargoDependencyNames(manifest, "dev-dependencies")
		for name := range cargoDependencyNames(manifest, "dependencies", "build-dependencies") {
			delete(devNames, name)
		}
	}

	edges := map[string][]string{}
	var prod, dev []string
	registry := map[string]bool{}
	links := 0
	for _, id := range ids {
		entry := byID[id]
		source, hasSource := str(get(entry, "source"))
		registry[id] = hasSource && (strings.HasPrefix(source, "registry+") || strings.HasPrefix(source, "sparse+"))
		name := strOr(get(entry, "name"), "")
		for _, r := range entries(get(entry, "dependencies")) {
			to, ok := resolve(strOr(r.value, ""))
			if !ok {
				continue
			}
			if err := link(&links, "Cargo.lock", 1); err != nil {
				return nil, err
			}
			switch {
			case hasSource:
				edges[id] = append(edges[id], to)
			case devNames != nil && name == root && devNames[strings.SplitN(to, " ", 2)[0]]:
				dev = append(dev, to)
			default:
				prod = append(prod, to)
			}
		}
	}
	var isDev func(string) *bool
	if devNames != nil {
		isDev = devClassifier(edges, prod, dev)
	}
	direct := map[string]bool{}
	for _, id := range append(append([]string{}, prod...), dev...) {
		direct[id] = true
	}

	var packages []Package
	for _, id := range ids {
		if !registry[id] {
			continue
		}
		var dev *bool
		if isDev != nil {
			dev = isDev(id)
		}
		entry := byID[id]
		packages = append(packages, Package{CratesIo, strOr(get(entry, "name"), ""), strOr(get(entry, "version"), ""), dev, boolPtr(direct[id]), false})
	}
	return packages, nil
}

// cargoDependencyNames: crate names of Cargo.toml dependency tables, target-specific ones included ("package" renames).
func cargoDependencyNames(manifest any, tables ...string) map[string]bool {
	scopes := []any{manifest}
	for _, e := range entries(get(manifest, "target")) {
		scopes = append(scopes, e.value)
	}
	names := map[string]bool{}
	for _, scope := range scopes {
		for _, table := range tables {
			for _, e := range entries(get(scope, table)) {
				names[strOr(get(e.value, "package"), e.key)] = true
			}
		}
	}
	return names
}
