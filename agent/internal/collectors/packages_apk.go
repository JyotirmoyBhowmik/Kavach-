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

func collectAPK(env Env, distroID string) ([]protocol.PackageItem, error) {
	raw, err := env.readFile("/lib/apk/db/installed")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return ParseAPKInstalled(raw, distroID), nil
}

// ParseAPKInstalled parses Alpine /lib/apk/db/installed stanzas into PackageItems.
func ParseAPKInstalled(raw []byte, distroID string) []protocol.PackageItem {
	if distroID == "" {
		distroID = "alpine"
	}
	var out []protocol.PackageItem
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	cur := make(map[string]string)
	flush := func() {
		if len(cur) == 0 {
			return
		}
		defer func() { cur = make(map[string]string) }()

		name := strings.TrimSpace(cur["P"])
		ver := strings.TrimSpace(cur["V"])
		arch := strings.TrimSpace(cur["A"])
		origin := strings.TrimSpace(cur["o"])
		if name == "" || ver == "" {
			return
		}
		if arch == "" {
			arch = "noarch"
		}
		if origin == "" {
			origin = name
		}
		purl := truncate(fmt.Sprintf("pkg:apk/%s/%s@%s?arch=%s", distroID, name, ver, arch), 512)
		out = append(out, protocol.PackageItem{
			Ecosystem:    "apk",
			Name:         truncate(name, 255),
			Version:      truncate(ver, 128),
			Architecture: truncate(arch, 32),
			Source:       truncate(origin, 128),
			PURL:         &purl,
		})
	}

	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if idx := strings.IndexByte(line, ':'); idx == 1 {
			cur[line[:1]] = strings.TrimSpace(line[2:])
		}
	}
	flush()
	return out
}
