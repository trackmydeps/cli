package discover

import (
	"reflect"
	"strings"
	"testing"
)

// Everything pip accepts passes (the forms found in the requirements files of 16 public projects and in pip's
// documentation); a line of anything else is named by its number only.
func TestRequirementsKnowsPipsSyntax(t *testing.T) {
	valid := strings.Join([]string{
		"# comment", "", "  # indented", "django", "flask==3.0.0  # why", "a.b-c_d == 1.0", "x===2004d", "y == 1.0.post1.dev2+local.1",
		"z>=1,<2", "z >= 1 , != 1.5.*", "z (>=1,<2)", "z~=1.4.2", "z[extra1, extra2]==1.0", "z[] ==1", "z==1!2.0", "z==v1.0rc1",
		`z==1.0 ; python_version < "3.9" and (sys_platform == 'win32' or extra == "x")`, "z; python_version<'3'", "z==1;python_version not in '2.7'",
		"z==1.0 \\\n    --hash=sha256:aaaa \\\n    --hash=sha256:bbbb", "z==1.0 --hash=sha256:aaaa", `z==1.0 --global-option="--x" --config-settings "a=b"`,
		"-i https://example.com/simple", "-ihttps://example.com/simple", "--index-url=https://example.com", "--extra-index-url https://example.com",
		"--no-index", "-f https://example.com/links", "--find-links ./wheels", "--no-binary :all:", "--only-binary=:none:", "--prefer-binary",
		"--require-hashes", "--pre", "--trusted-host example.com", "--use-feature=fast-deps", "-c constraints.txt", "--constraint=constraints.txt", "-cconstraints.txt",
		"-e .", "-e ./lib[dev]", "--editable=git+https://example.com/a.git@v1#egg=eggy", "-e git+ssh://git@example.com/b.git#egg=eggb&subdirectory=x",
		"git+https://example.com/c.git@main#egg=eggc", "https://example.com/d-1.0.whl", "w @ https://example.com/w-1.0.whl ; python_version > '3'",
		"w[x]@git+https://example.com/w.git@abc", "./local", "../sibling", "local.whl", "dist/pkg-1.0.tar.gz", "/abs/pkg.zip", "file:///srv/pkg.whl",
		"v==${VERSION}", "lib==1.0,",
	}, "\n")
	if _, _, _, unreadable := requirements([]byte("\xef\xbb\xbf"+valid), true); unreadable != nil {
		all := strings.Split(valid, "\n")
		for _, n := range unreadable {
			t.Errorf("line %d isn't accepted: %s", n, all[n-1])
		}
	}
	for _, line := range []string{
		"PASSWORD=hunter2", "TOKEN: abc", "hello world", "export X=1", "{", "}", `"key": "value"`, "-----BEGIN PRIVATE KEY-----", "aaaa+/bbbb=", "user@example.com x",
		"a==1 b==2", "a==", "a==1 ; secret", "--password hunter2", "a==1 --password=x", "a = 1", "<html>", "[section]", "aaaa.bbbb.cccc==",
	} {
		clean, _, unpinned, unreadable := requirements([]byte("ok==1\n"+line+"\n"), false)
		if string(clean) != "ok==1\n" || unpinned != nil || !reflect.DeepEqual(unreadable, []int{2}) {
			t.Errorf("%q: kept %q, unpinned %v, unreadable %v", line, clean, unpinned, unreadable)
		}
	}
}
