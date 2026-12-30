package collectors

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollectAppDependenciesFixturesAndTraps(t *testing.T) {
	dir := t.TempDir()

	// Python requirements fixture (includes comment and flag traps)
	mustWrite := func(rel, content string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite("py/requirements.txt", "# comment\n-r base.txt\nrequests==2.31.0\nflask==2.2.5; python_version>='3.8'\n")
	mustWrite("node/package-lock.json", `{"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"}}}`)
	mustWrite("java/META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties", "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n")
	mustWrite("ruby/Gemfile.lock", "GEM\n  specs:\n    rails (7.0.4)\n      activesupport (= 7.0.4)\n\n")
	mustWrite("php/composer.lock", `{"packages":[{"name":"symfony/http-kernel","version":"v6.2.0"}]}`)
	mustWrite("dotnet/app.deps.json", `{"libraries":{"Newtonsoft.Json/12.0.3":{}}}`)
	// Trap: oversized metadata file exceeding limit must be skipped safely.
	big := make([]byte, 2048)
	for i := range big {
		big[i] = 'a'
	}
	mustWrite("trap/requirements-big.txt", string(big))

	opts := DefaultAppDepOptions()
	opts.Paths = []string{dir}
	opts.MaxFileBytes = 1024

	pkgs, err := CollectAppDependencies(opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	want := map[string]string{
		"pypi:requests":                                "2.31.0",
		"pypi:flask":                                   "2.2.5",
		"npm:lodash":                                   "4.17.20",
		"maven:org.apache.logging.log4j:log4j-core":    "2.14.1",
		"gem:rails":                                    "7.0.4",
		"composer:symfony/http-kernel":                 "6.2.0",
		"nuget:Newtonsoft.Json":                        "12.0.3",
	}
	got := make(map[string]string, len(pkgs))
	for _, p := range pkgs {
		got[p.Ecosystem+":"+p.Name] = p.Version
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("missing or wrong %s: got %q, want %q", k, got[k], v)
		}
	}
}
