package collectors

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

func collectRPM(ctx context.Context, env Env, distroID string) ([]protocol.PackageItem, error) {
	// Support fixture override via /var/lib/rpm/kavach-rpm-qa.tsv when testing without rpm binary,
	// or real read-only rpm query on RHEL/Rocky/Alma/Fedora hosts.
	if fixture, err := env.readFile("/var/lib/rpm/kavach-rpm-qa.tsv"); err == nil {
		return ParseRPMOutput(fixture, distroID), nil
	}
	if _, err := env.stat("/var/lib/rpm"); err != nil {
		if _, err2 := env.stat("/usr/lib/sysimage/rpm"); err2 != nil {
			return nil, nil
		}
	}
	if env.LookPath == nil || env.RunReadCmd == nil {
		return nil, nil
	}
	rpmBin, err := env.LookPath("rpm")
	if err != nil {
		return nil, nil
	}
	out, err := env.RunReadCmd(
		ctx,
		rpmBin,
		"-qa",
		"--nosignature",
		"--nodigest",
		"--qf",
		"%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n",
	)
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return ParseRPMOutput(out, distroID), nil
}

// ParseRPMOutput parses tab-delimited rpm -qa output into normalized PackageItems.
func ParseRPMOutput(raw []byte, distroID string) []protocol.PackageItem {
	if distroID == "" {
		distroID = "rhel"
	}
	var out []protocol.PackageItem
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 6 {
			continue
		}
		name := strings.TrimSpace(cols[0])
		epochRaw := strings.TrimSpace(cols[1])
		version := strings.TrimSpace(cols[2])
		release := strings.TrimSpace(cols[3])
		arch := strings.TrimSpace(cols[4])
		sourceRPM := strings.TrimSpace(cols[5])

		if name == "" || version == "" || name == "gpg-pubkey" {
			continue
		}
		if arch == "" || arch == "(none)" {
			arch = "noarch"
		}
		fullVer := version
		if release != "" && release != "(none)" {
			fullVer = version + "-" + release
		}
		source := extractRPMSourceName(sourceRPM, name)

		var epochPtr *string
		if epochRaw != "" && epochRaw != "0" && epochRaw != "(none)" {
			ep := truncate(epochRaw, 16)
			epochPtr = &ep
		}
		var relPtr *string
		if release != "" && release != "(none)" {
			r := truncate(release, 64)
			relPtr = &r
		}

		purl := truncate(fmt.Sprintf("pkg:rpm/%s/%s@%s?arch=%s", distroID, name, fullVer, arch), 512)
		out = append(out, protocol.PackageItem{
			Ecosystem:    "rpm",
			Name:         truncate(name, 255),
			Version:      truncate(fullVer, 128),
			Release:      relPtr,
			Epoch:        epochPtr,
			Architecture: truncate(arch, 32),
			Source:       truncate(source, 128),
			PURL:         &purl,
		})
	}
	return out
}

func extractRPMSourceName(sourceRPM, fallback string) string {
	if sourceRPM == "" || sourceRPM == "(none)" {
		return fallback
	}
	s := strings.TrimSuffix(sourceRPM, ".src.rpm")
	s = strings.TrimSuffix(s, ".nosrc.rpm")
	// Format is typically <name>-<version>-<release>; strip last two hyphen segments.
	if idx := strings.LastIndexByte(s, '-'); idx > 0 {
		s = s[:idx]
		if idx2 := strings.LastIndexByte(s, '-'); idx2 > 0 {
			return s[:idx2]
		}
	}
	return fallback
}
