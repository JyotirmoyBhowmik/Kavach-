package collectors

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

func collectSnap(ctx context.Context, env Env) ([]protocol.PackageItem, error) {
	if fixture, err := env.readFile("/var/lib/snapd/kavach-snap-list.txt"); err == nil {
		return ParseSnapList(fixture, normArch(env.GoArch)), nil
	}
	if env.LookPath == nil || env.RunReadCmd == nil {
		return nil, nil
	}
	snapBin, err := env.LookPath("snap")
	if err != nil {
		return nil, nil
	}
	out, err := env.RunReadCmd(ctx, snapBin, "list")
	if err != nil && len(out) == 0 {
		return nil, nil // snapd service inactive or absent is non-fatal
	}
	return ParseSnapList(out, normArch(env.GoArch)), nil
}

// ParseSnapList parses `snap list` stdout into normalized snap PackageItems.
func ParseSnapList(raw []byte, arch string) []protocol.PackageItem {
	var out []protocol.PackageItem
	sc := bufio.NewScanner(bytes.NewReader(raw))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first && strings.HasPrefix(line, "Name") {
			first = false
			continue
		}
		first = false
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		name := fields[0]
		ver := fields[1]
		publisher := fields[3]
		if publisher == "" || publisher == "-" {
			publisher = "snapcraft"
		}
		purl := truncate(fmt.Sprintf("pkg:generic/%s@%s?ecosystem=snap", name, ver), 512)
		out = append(out, protocol.PackageItem{
			Ecosystem:    "snap",
			Name:         truncate(name, 255),
			Version:      truncate(ver, 128),
			Architecture: truncate(arch, 32),
			Source:       truncate(publisher, 128),
			PURL:         &purl,
		})
	}
	return out
}

func collectFlatpak(ctx context.Context, env Env) ([]protocol.PackageItem, error) {
	if fixture, err := env.readFile("/var/lib/flatpak/kavach-flatpak-list.tsv"); err == nil {
		return ParseFlatpakList(fixture), nil
	}
	if env.LookPath == nil || env.RunReadCmd == nil {
		return nil, nil
	}
	fpBin, err := env.LookPath("flatpak")
	if err != nil {
		return nil, nil
	}
	out, err := env.RunReadCmd(ctx, fpBin, "list", "--app", "--columns=application,version,arch,origin")
	if err != nil && len(out) == 0 {
		return nil, nil
	}
	return ParseFlatpakList(out), nil
}

// ParseFlatpakList parses tab-separated `flatpak list` columns into flatpak PackageItems.
func ParseFlatpakList(raw []byte) []protocol.PackageItem {
	var out []protocol.PackageItem
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 1 {
			continue
		}
		appID := strings.TrimSpace(cols[0])
		if appID == "" || strings.EqualFold(appID, "application") {
			continue
		}
		ver := "unknown"
		if len(cols) > 1 && strings.TrimSpace(cols[1]) != "" {
			ver = strings.TrimSpace(cols[1])
		}
		arch := "amd64"
		if len(cols) > 2 && strings.TrimSpace(cols[2]) != "" {
			arch = normArch(cols[2])
		}
		origin := "flathub"
		if len(cols) > 3 && strings.TrimSpace(cols[3]) != "" {
			origin = strings.TrimSpace(cols[3])
		}
		purl := truncate(fmt.Sprintf("pkg:generic/%s@%s?ecosystem=flatpak", appID, ver), 512)
		out = append(out, protocol.PackageItem{
			Ecosystem:    "flatpak",
			Name:         truncate(appID, 255),
			Version:      truncate(ver, 128),
			Architecture: truncate(arch, 32),
			Source:       truncate(origin, 128),
			PURL:         &purl,
		})
	}
	return out
}
