package collectors

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

func collectDPKG(env Env, distroID string) ([]protocol.PackageItem, error) {
	raw, err := env.readFile("/var/lib/dpkg/status")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	pkgs := ParseDPKGStatus(raw, distroID)
	if entries, dirErr := env.readDir("/var/lib/dpkg/status.d"); dirErr == nil {
		for _, de := range entries {
			if de.IsDir() || strings.HasSuffix(de.Name(), ".md5sums") {
				continue
			}
			if extra, rerr := env.readFile("/var/lib/dpkg/status.d/" + de.Name()); rerr == nil {
				pkgs = append(pkgs, ParseDPKGStatus(extra, distroID)...)
			}
		}
	}
	return pkgs, nil
}

// ParseDPKGStatus parses /var/lib/dpkg/status RFC822 stanzas into PackageItems.
func ParseDPKGStatus(raw []byte, distroID string) []protocol.PackageItem {
	if distroID == "" {
		distroID = "debian"
	}
	var out []protocol.PackageItem
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	cur := make(map[string]string)
	lastKey := ""
	flush := func() {
		if len(cur) == 0 {
			return
		}
		defer func() {
			cur = make(map[string]string)
			lastKey = ""
		}()
		status := strings.ToLower(cur["Status"])
		if status != "" && !strings.HasSuffix(status, "installed") {
			return
		}
		name := strings.TrimSpace(cur["Package"])
		ver := strings.TrimSpace(cur["Version"])
		arch := strings.TrimSpace(cur["Architecture"])
		if name == "" || ver == "" {
			return
		}
		if arch == "" {
			arch = "all"
		}
		src := strings.TrimSpace(cur["Source"])
		if idx := strings.IndexByte(src, '('); idx != -1 {
			src = strings.TrimSpace(src[:idx])
		}
		if src == "" {
			src = name
		}
		var epochPtr *string
		if colon := strings.IndexByte(ver, ':'); colon > 0 {
			ep := truncate(ver[:colon], 16)
			epochPtr = &ep
		}
		purl := truncate(fmt.Sprintf("pkg:deb/%s/%s@%s?arch=%s", distroID, name, ver, arch), 512)
		out = append(out, protocol.PackageItem{
			Ecosystem:    "deb",
			Name:         truncate(name, 255),
			Version:      truncate(ver, 128),
			Epoch:        epochPtr,
			Architecture: truncate(arch, 32),
			Source:       truncate(src, 128),
			PURL:         &purl,
		})
	}

	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			// Continuation line (e.g., Description) - skip accumulating giant descriptions.
			_ = lastKey
			continue
		}
		if idx := strings.IndexByte(line, ':'); idx > 0 {
			k := strings.TrimSpace(line[:idx])
			v := strings.TrimSpace(line[idx+1:])
			cur[k] = v
			lastKey = k
		}
	}
	flush()
	return out
}
