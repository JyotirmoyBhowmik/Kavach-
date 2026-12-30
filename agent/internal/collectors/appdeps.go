package collectors

import (
	"bufio"
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

// AppDepOptions configures bounded, metadata-only application dependency discovery.
type AppDepOptions struct {
	Paths        []string
	MaxDepth     int
	MaxFiles     int
	MaxFileBytes int64
}

// DefaultAppDepOptions returns conservative limits preventing excessive disk/CPU use.
func DefaultAppDepOptions() AppDepOptions {
	return AppDepOptions{
		MaxDepth:     6,
		MaxFiles:     5000,
		MaxFileBytes: 2 * 1024 * 1024, // 2 MiB metadata limit
	}
}

// CollectAppDependencies discovers language dependencies in configured host paths.
// Only package metadata files and Go buildinfo headers are inspected; arbitrary source
// or data files are never read.
func CollectAppDependencies(opts AppDepOptions) ([]protocol.PackageItem, error) {
	if opts.MaxDepth <= 0 {
		opts.MaxDepth = 6
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = 5000
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = 2 * 1024 * 1024
	}

	var out []protocol.PackageItem
	seen := make(map[string]struct{})
	addPkg := func(eco, name, ver, purl, src string) {
		name = strings.TrimSpace(name)
		ver = strings.TrimSpace(ver)
		if name == "" || ver == "" {
			return
		}
		key := eco + ":" + name + "@" + ver
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		p := truncate(purl, 512)
		out = append(out, protocol.PackageItem{
			Ecosystem:    eco,
			Name:         truncate(name, 255),
			Version:      truncate(ver, 128),
			Architecture: "all",
			Source:       truncate(src, 128),
			PURL:         &p,
		})
	}

	filesVisited := 0
	for _, root := range opts.Paths {
		cleanRoot := filepath.Clean(root)
		info, err := os.Stat(cleanRoot)
		if err != nil || !info.IsDir() {
			continue
		}
		baseDepth := strings.Count(cleanRoot, string(filepath.Separator))
		_ = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			depth := strings.Count(path, string(filepath.Separator)) - baseDepth
			if d.IsDir() {
				if depth > opts.MaxDepth || d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if filesVisited >= opts.MaxFiles {
				return filepath.SkipAll
			}
			filesVisited++

			base := d.Name()
			lower := strings.ToLower(base)
			switch {
			case lower == "metadata" && strings.Contains(strings.ToLower(path), ".dist-info"):
				if raw, ok := readBoundedFile(path, opts.MaxFileBytes); ok {
					name, ver := parsePythonMetadata(raw)
					addPkg("pypi", name, ver, fmt.Sprintf("pkg:pypi/%s@%s", name, ver), "dist-info")
				}
			case strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt"):
				if raw, ok := readBoundedFile(path, opts.MaxFileBytes); ok {
					for _, pv := range parseRequirementsTxt(raw) {
						addPkg("pypi", pv[0], pv[1], fmt.Sprintf("pkg:pypi/%s@%s", pv[0], pv[1]), base)
					}
				}
			case lower == "package-lock.json":
				if raw, ok := readBoundedFile(path, opts.MaxFileBytes); ok {
					for _, pv := range parsePackageLockJSON(raw) {
						addPkg("npm", pv[0], pv[1], fmt.Sprintf("pkg:npm/%s@%s", pv[0], pv[1]), base)
					}
				}
			case lower == "pom.properties":
				if raw, ok := readBoundedFile(path, opts.MaxFileBytes); ok {
					if g, a, v := parsePomProperties(raw); a != "" && v != "" {
						name := a
						purl := fmt.Sprintf("pkg:maven/%s@%s", a, v)
						if g != "" {
							name = g + ":" + a
							purl = fmt.Sprintf("pkg:maven/%s/%s@%s", g, a, v)
						}
						addPkg("maven", name, v, purl, base)
					}
				}
			case lower == "gemfile.lock":
				if raw, ok := readBoundedFile(path, opts.MaxFileBytes); ok {
					for _, pv := range parseGemfileLock(raw) {
						addPkg("gem", pv[0], pv[1], fmt.Sprintf("pkg:gem/%s@%s", pv[0], pv[1]), base)
					}
				}
			case lower == "composer.lock":
				if raw, ok := readBoundedFile(path, opts.MaxFileBytes); ok {
					for _, pv := range parseComposerLock(raw) {
						addPkg("composer", pv[0], pv[1], fmt.Sprintf("pkg:composer/%s@%s", pv[0], pv[1]), base)
					}
				}
			case strings.HasSuffix(lower, ".deps.json"):
				if raw, ok := readBoundedFile(path, opts.MaxFileBytes); ok {
					for _, pv := range parseDotnetDepsJSON(raw) {
						addPkg("nuget", pv[0], pv[1], fmt.Sprintf("pkg:nuget/%s@%s", pv[0], pv[1]), base)
					}
				}
			default:
				if bi, err := buildinfo.ReadFile(path); err == nil && bi != nil {
					for _, dep := range bi.Deps {
						if dep.Path != "" && dep.Version != "" {
							addPkg(
								"golang",
								dep.Path,
								dep.Version,
								fmt.Sprintf("pkg:golang/%s@%s", dep.Path, dep.Version),
								"go-buildinfo",
							)
						}
					}
				}
			}
			return nil
		})
	}
	return out, nil
}

func readBoundedFile(path string, maxBytes int64) ([]byte, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > maxBytes {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, false
	}
	return data, true
}

func parsePythonMetadata(raw []byte) (string, string) {
	var name, ver string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			break // headers end at first blank line
		}
		if strings.HasPrefix(line, "Name:") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
		} else if strings.HasPrefix(line, "Version:") {
			ver = strings.TrimSpace(strings.TrimPrefix(line, "Version:"))
		}
	}
	return name, ver
}

func parseRequirementsTxt(raw []byte) [][2]string {
	var out [][2]string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.Index(line, "=="); idx > 0 {
			name := strings.TrimSpace(line[:idx])
			ver := strings.TrimSpace(strings.SplitN(line[idx+2:], ";", 2)[0])
			ver = strings.TrimSpace(strings.SplitN(ver, " ", 2)[0])
			if name != "" && ver != "" {
				out = append(out, [2]string{name, ver})
			}
		}
	}
	return out
}

func parsePackageLockJSON(raw []byte) [][2]string {
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	var out [][2]string
	for pkgPath, entry := range doc.Packages {
		if pkgPath == "" || entry.Version == "" {
			continue
		}
		name := entry.Name
		if name == "" {
			if idx := strings.LastIndex(pkgPath, "node_modules/"); idx >= 0 {
				name = pkgPath[idx+len("node_modules/"):]
			}
		}
		if name != "" {
			out = append(out, [2]string{name, entry.Version})
		}
	}
	if len(out) == 0 {
		for name, entry := range doc.Dependencies {
			if name != "" && entry.Version != "" {
				out = append(out, [2]string{name, entry.Version})
			}
		}
	}
	return out
}

func parsePomProperties(raw []byte) (groupID, artifactID, version string) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "groupId":
			groupID = strings.TrimSpace(v)
		case "artifactId":
			artifactID = strings.TrimSpace(v)
		case "version":
			version = strings.TrimSpace(v)
		}
	}
	return groupID, artifactID, version
}

func parseGemfileLock(raw []byte) [][2]string {
	var out [][2]string
	inSpecs := false
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		rawLine := sc.Text()
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "specs:" {
			inSpecs = true
			continue
		}
		if inSpecs && trimmed == "" {
			inSpecs = false
			continue
		}
		if inSpecs && strings.HasPrefix(rawLine, "    ") && !strings.HasPrefix(rawLine, "      ") {
			fields := strings.Fields(trimmed)
			if len(fields) == 2 && strings.HasPrefix(fields[1], "(") && strings.HasSuffix(fields[1], ")") {
				ver := strings.TrimSuffix(strings.TrimPrefix(fields[1], "("), ")")
				out = append(out, [2]string{fields[0], ver})
			}
		}
	}
	return out
}

func parseComposerLock(raw []byte) [][2]string {
	var doc struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		PackagesDev []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages-dev"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	var out [][2]string
	for _, p := range append(doc.Packages, doc.PackagesDev...) {
		if p.Name != "" && p.Version != "" {
			out = append(out, [2]string{p.Name, strings.TrimPrefix(p.Version, "v")})
		}
	}
	return out
}

func parseDotnetDepsJSON(raw []byte) [][2]string {
	var doc struct {
		Libraries map[string]json.RawMessage `json:"libraries"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	var out [][2]string
	for libKey := range doc.Libraries {
		name, ver, ok := strings.Cut(libKey, "/")
		if ok && name != "" && ver != "" {
			out = append(out, [2]string{name, ver})
		}
	}
	return out
}
