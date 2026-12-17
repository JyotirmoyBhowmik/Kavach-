package collectors

import (
	"context"
	"sort"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

const maxReportedPackages = 25000

// CollectPackages gathers installed packages across dpkg, rpm, apk, and optionally snap & flatpak.
func CollectPackages(ctx context.Context, env Env, distroID string, ecosystems []string, includeSnap, includeFlatpak bool) ([]protocol.PackageItem, []string) {
	allowed := make(map[string]bool)
	if len(ecosystems) == 0 {
		allowed["deb"] = true
		allowed["rpm"] = true
		allowed["apk"] = true
		allowed["snap"] = includeSnap
		allowed["flatpak"] = includeFlatpak
	} else {
		for _, e := range ecosystems {
			allowed[e] = true
		}
	}

	var all []protocol.PackageItem
	var warnings []string

	if allowed["deb"] {
		pkgs, err := collectDPKG(env, distroID)
		if err != nil {
			warnings = append(warnings, "dpkg:"+err.Error())
		} else {
			all = append(all, pkgs...)
		}
	}
	if allowed["rpm"] {
		pkgs, err := collectRPM(ctx, env, distroID)
		if err != nil {
			warnings = append(warnings, "rpm:"+err.Error())
		} else {
			all = append(all, pkgs...)
		}
	}
	if allowed["apk"] {
		pkgs, err := collectAPK(env, distroID)
		if err != nil {
			warnings = append(warnings, "apk:"+err.Error())
		} else {
			all = append(all, pkgs...)
		}
	}
	if includeSnap && allowed["snap"] {
		pkgs, err := collectSnap(ctx, env)
		if err != nil {
			warnings = append(warnings, "snap:"+err.Error())
		} else {
			all = append(all, pkgs...)
		}
	}
	if includeFlatpak && allowed["flatpak"] {
		pkgs, err := collectFlatpak(ctx, env)
		if err != nil {
			warnings = append(warnings, "flatpak:"+err.Error())
		} else {
			all = append(all, pkgs...)
		}
	}

	all = deduplicateAndSortPackages(all)
	if len(all) > maxReportedPackages {
		all = all[:maxReportedPackages]
	}
	return all, warnings
}

func deduplicateAndSortPackages(items []protocol.PackageItem) []protocol.PackageItem {
	seen := make(map[string]protocol.PackageItem, len(items))
	for _, p := range items {
		k := p.Ecosystem + "\x00" + p.Name + "\x00" + p.Version + "\x00" + p.Architecture
		if _, exists := seen[k]; !exists {
			seen[k] = p
		}
	}
	out := make([]protocol.PackageItem, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		return out[i].Architecture < out[j].Architecture
	})
	return out
}
