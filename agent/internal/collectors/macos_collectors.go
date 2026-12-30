package collectors

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

// MacOSPosture captures read-only macOS endpoint security posture signals.
type MacOSPosture struct {
	OSVersion        string `json:"os_version"`
	OSBuild          string `json:"os_build"`
	FileVaultEnabled *bool  `json:"filevault_enabled,omitempty"`
	FirewallEnabled  *bool  `json:"firewall_enabled,omitempty"`
	SIPEnabled       *bool  `json:"sip_enabled,omitempty"`
	GatekeeperActive *bool  `json:"gatekeeper_active,omitempty"`
}

// ParseMacOSSwVers parses `sw_vers` output into product version and build version.
func ParseMacOSSwVers(raw []byte) (version, build string) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "ProductVersion:") {
			version = strings.TrimSpace(strings.TrimPrefix(line, "ProductVersion:"))
		} else if strings.HasPrefix(line, "BuildVersion:") {
			build = strings.TrimSpace(strings.TrimPrefix(line, "BuildVersion:"))
		}
	}
	return version, build
}

// ParseHomebrewList parses `brew list --versions` (or `--cask --versions`) stdout.
func ParseHomebrewList(raw []byte, arch string, isCask bool) []protocol.PackageItem {
	var out []protocol.PackageItem
	src := "homebrew"
	if isCask {
		src = "homebrew-cask"
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		ver := fields[len(fields)-1]
		purl := truncate(fmt.Sprintf("pkg:brew/%s@%s", name, ver), 512)
		out = append(out, protocol.PackageItem{
			Ecosystem:    "brew",
			Name:         truncate(name, 255),
			Version:      truncate(ver, 128),
			Architecture: normArch(arch),
			Source:       src,
			PURL:         &purl,
		})
	}
	return out
}

// ParseMacOSInfoPlist extracts CFBundleName / CFBundleShortVersionString from XML plist text.
func ParseMacOSInfoPlist(raw []byte) (name, version string) {
	lines := strings.Split(string(raw), "\n")
	for i := 0; i+1 < len(lines); i++ {
		keyLine := strings.TrimSpace(lines[i])
		valLine := strings.TrimSpace(lines[i+1])
		val := strings.TrimPrefix(strings.TrimSuffix(valLine, "</string>"), "<string>")
		if keyLine == "<key>CFBundleName</key>" && val != "" {
			name = strings.TrimSpace(val)
		} else if keyLine == "<key>CFBundleShortVersionString</key>" && val != "" {
			version = strings.TrimSpace(val)
		}
	}
	return name, version
}

// ParseMacOSPosture parses outputs from fdesetup, socketfilterfw, csrutil, and spctl.
func ParseMacOSPosture(swVers, fde, fw, sip, spctl []byte) MacOSPosture {
	osVer, osBuild := ParseMacOSSwVers(swVers)
	p := MacOSPosture{OSVersion: osVer, OSBuild: osBuild}
	if len(fde) > 0 {
		s := strings.ToLower(string(fde))
		v := strings.Contains(s, "filevault is on")
		p.FileVaultEnabled = &v
	}
	if len(fw) > 0 {
		s := strings.ToLower(string(fw))
		v := strings.Contains(s, "enabled") && !strings.Contains(s, "disabled")
		p.FirewallEnabled = &v
	}
	if len(sip) > 0 {
		s := strings.ToLower(string(sip))
		v := strings.Contains(s, "enabled")
		p.SIPEnabled = &v
	}
	if len(spctl) > 0 {
		s := strings.ToLower(string(spctl))
		v := strings.Contains(s, "assessments enabled")
		p.GatekeeperActive = &v
	}
	return p
}

// CollectMacOSPackages gathers Homebrew formulae/casks using read-only fixed commands.
func CollectMacOSPackages(ctx context.Context, env Env) []protocol.PackageItem {
	if env.LookPath == nil || env.RunReadCmd == nil {
		return nil
	}
	var out []protocol.PackageItem
	if brewBin, err := env.LookPath("brew"); err == nil {
		if raw, err := env.RunReadCmd(ctx, brewBin, "list", "--versions"); err == nil {
			out = append(out, ParseHomebrewList(raw, env.GoArch, false)...)
		}
		if raw, err := env.RunReadCmd(ctx, brewBin, "list", "--cask", "--versions"); err == nil {
			out = append(out, ParseHomebrewList(raw, env.GoArch, true)...)
		}
	}
	return out
}
