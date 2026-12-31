package ospkg

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWebParity: Read must give what the web's paste parser gives for the same files (testdata/README.md).
func TestWebParity(t *testing.T) {
	cases, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, c := range cases {
		if !c.IsDir() || c.Name() == "golden" {
			continue
		}
		seen++
		t.Run(c.Name(), func(t *testing.T) {
			inventory, err := Read(filepath.Join("testdata", c.Name()))
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			encoder := json.NewEncoder(&got)
			encoder.SetEscapeHTML(false)
			encoder.SetIndent("", "  ")
			if err := encoder.Encode(inventory); err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(filepath.Join("testdata", "golden", c.Name()+".json"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Errorf("differs from golden/%s.json:\n%s", c.Name(), got.String())
			}
		})
	}
	if seen == 0 {
		t.Fatal("no parity cases")
	}
}

func TestRelease(t *testing.T) {
	for _, c := range []struct{ content, want string }{
		{"ID=debian\nVERSION_ID=\"12\"\n", "Debian:12"},
		{"ID=debian\nVERSION_ID=\"11\"\n", "Debian:11"},
		{"ID=ubuntu\nVERSION_ID=\"24.04\"\n", "Ubuntu:24.04:LTS"},
		{"ID=ubuntu\nVERSION_ID=\"24.10\"\n", "Ubuntu:24.10"},
		{"ID=ubuntu\nVERSION_ID=\"23.04\"\n", "Ubuntu:23.04"},
		{"ID=alpine\nVERSION_ID=3.21.10\n", "Alpine:v3.21"},
		{"ID=\"ubuntu\"\r\nVERSION_ID=\"22.04\"\r\n", "Ubuntu:22.04:LTS"},
		{"ID=alpine\n", ""}, // edge without VERSION_ID
		{"ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"21.3\"\n", ""}, // never guessed from ID_LIKE
		{"ID=\"debian\nVERSION_ID=12\n", ""},                                   // broken quotes match nothing
	} {
		if got := Release(c.content); got != c.want {
			t.Errorf("Release(%q) = %q, want %q", c.content, got, c.want)
		}
	}
}

func TestUnsupportedSystemsAreReported(t *testing.T) {
	const notCovered = "is not supported: we cover Debian 12 and 13, Ubuntu 22.04, 24.04 and 26.04 LTS, and Alpine"
	const rpm = "is rpm-based; Red Hat, Rocky, Alma and other rpm distributions are not supported yet"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"rocky", map[string]string{"etc/os-release": "PRETTY_NAME=\"Rocky Linux 9.4 (Blue Onyx)\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n"},
			"skipped: Rocky Linux 9.4 (Blue Onyx) " + rpm},
		{"opensuse by ID_LIKE", map[string]string{"usr/lib/os-release": "PRETTY_NAME=\"openSUSE Leap 15.6\"\nID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n"},
			"skipped: openSUSE Leap 15.6 " + rpm},
		{"rpm database without os-release", map[string]string{"var/lib/rpm/rpmdb.sqlite": ""}, "skipped: this system " + rpm},
		{"debian 11", map[string]string{"etc/os-release": "PRETTY_NAME=\"Debian GNU/Linux 11 (bullseye)\"\nID=debian\nVERSION_ID=\"11\"\n"},
			"skipped: Debian GNU/Linux 11 (bullseye) " + notCovered},
		{"ubuntu 24.10", map[string]string{"etc/os-release": "PRETTY_NAME=\"Ubuntu 24.10\"\nID=ubuntu\nVERSION_ID=\"24.10\"\n"},
			"skipped: Ubuntu 24.10 " + notCovered},
		{"ubuntu 20.04", map[string]string{"etc/os-release": "PRETTY_NAME=\"Ubuntu 20.04.6 LTS\"\nID=ubuntu\nVERSION_ID=\"20.04\"\n"},
			"skipped: Ubuntu 20.04.6 LTS " + notCovered},
		{"alpine edge", map[string]string{"etc/os-release": "PRETTY_NAME=\"Alpine Linux edge\"\nID=alpine\n"},
			"skipped: Alpine Linux edge " + notCovered},
		{"linux mint", map[string]string{"etc/os-release": "PRETTY_NAME=\"Linux Mint 21.3\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"21.3\"\n"},
			"skipped: Linux Mint 21.3 " + notCovered},
		{"arch", map[string]string{"etc/os-release": "NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\n"},
			"skipped: Arch Linux " + notCovered},
		{"no os-release", map[string]string{}, "skipped: no etc/os-release or usr/lib/os-release under "},
		{"debian without dpkg status", map[string]string{"etc/os-release": "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\n"},
			"Debian GNU/Linux 12 (bookworm) under "},
		{"alpine without apk database", map[string]string{"etc/os-release": "ID=alpine\nVERSION_ID=3.21.0\n"}, "has no /lib/apk/db/installed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			for name, content := range c.files {
				write(t, root, name, content)
			}
			_, err := Read(root)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestDebianWithAnRpmDatabaseIsStillDebian(t *testing.T) {
	root := t.TempDir()
	write(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
	write(t, root, "var/lib/rpm/Packages", "")
	write(t, root, "var/lib/dpkg/status", "Package: rpm\nStatus: install ok installed\nVersion: 4.18.0+dfsg-1+b1\nSource: rpm (4.18.0+dfsg-1)\n")
	inventory, err := Read(root)
	if err != nil || inventory.Manager != "dpkg" || inventory.Packages[0].Version != "4.18.0+dfsg-1" {
		t.Fatalf("got %+v, %v", inventory, err)
	}
}

func TestSymlinksStayInsideTheRoot(t *testing.T) {
	root := t.TempDir()
	write(t, root, "usr/lib/os-release", "ID=alpine\nVERSION_ID=3.21.0\n")
	write(t, root, "lib/apk/db/installed", "P:musl\nV:1.2.5-r9\no:musl\n")
	// An exported image may link etc/os-release absolutely: that would read the os-release of the machine running
	// the CLI, so the link is refused and usr/lib/os-release read instead.
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/os-release", filepath.Join(root, "etc/os-release")); err != nil {
		t.Fatal(err)
	}
	inventory, err := Read(root)
	if err != nil || inventory.Ecosystem != "Alpine:v3.21" {
		t.Fatalf("got %+v, %v", inventory, err)
	}
}

func TestHost(t *testing.T) {
	root := t.TempDir()
	if hostname, kernel := Host(root); hostname != "" || kernel != "" {
		t.Fatalf("empty root: %q %q", hostname, kernel)
	}
	write(t, root, "etc/hostname", "  web-1 \nsecond\n")
	write(t, root, "proc/sys/kernel/osrelease", "6.8.0-151-generic\n")
	if hostname, kernel := Host(root); hostname != "web-1" || kernel != "6.8.0-151-generic" {
		t.Fatalf("got %q %q", hostname, kernel)
	}
}

func write(t *testing.T, root, name, content string) {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
