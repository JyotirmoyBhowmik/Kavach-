package collectors

import (
	"bufio"
	"bytes"
	"context"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

// CollectOSAndKernel reads OS release, version, build, and kernel metadata across Linux and Windows.
func CollectOSAndKernel(env Env) (protocol.OSInfo, protocol.KernelBuildInfo, error) {
	if env.effectivePlatform() == "windows" {
		data := env.WinData
		if data == nil {
			data = loadLiveWindowsData(context.Background(), env, Options{})
		}
		return collectWindowsOSAndKernel(env, data)
	}
	arch := normArch(env.GoArch)
	if arch != "amd64" && arch != "arm64" {
		arch = "amd64"
	}

	osInfo := protocol.OSInfo{
		Family:  "linux",
		Name:    "linux",
		Version: "unknown",
		Arch:    arch,
	}

	raw, err := env.readFile("/etc/os-release")
	if err != nil {
		raw, err = env.readFile("/usr/lib/os-release")
	}
	if err == nil {
		kv := parseKeyValueLines(raw)
		if id := kv["ID"]; id != "" {
			osInfo.Name = truncate(strings.ToLower(id), 80)
		} else if name := kv["NAME"]; name != "" {
			osInfo.Name = truncate(strings.ToLower(name), 80)
		}
		if ver := kv["VERSION_ID"]; ver != "" {
			osInfo.Version = truncate(ver, 64)
		} else if pretty := kv["PRETTY_NAME"]; pretty != "" {
			osInfo.Version = truncate(pretty, 64)
		}
		if codename := kv["VERSION_CODENAME"]; codename != "" {
			c := truncate(codename, 64)
			osInfo.Codename = &c
		}
		if cpe := kv["CPE_NAME"]; cpe != "" {
			c := truncate(cpe, 256)
			osInfo.CPE = &c
		}
	}

	kInfo := protocol.KernelBuildInfo{Release: "unknown"}
	if relBytes, relErr := env.readFile("/proc/sys/kernel/osrelease"); relErr == nil {
		rel := strings.TrimSpace(string(relBytes))
		if rel != "" {
			kInfo.Release = truncate(rel, 128)
		}
	}
	if verBytes, verErr := env.readFile("/proc/sys/kernel/version"); verErr == nil {
		ver := strings.TrimSpace(string(verBytes))
		if ver != "" {
			v := truncate(ver, 256)
			kInfo.Version = &v
		}
	}
	if err != nil && kInfo.Release == "unknown" {
		return osInfo, kInfo, err
	}
	return osInfo, kInfo, nil
}

func parseKeyValueLines(raw []byte) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		v = strings.Trim(v, `"'`)
		out[k] = v
	}
	return out
}
