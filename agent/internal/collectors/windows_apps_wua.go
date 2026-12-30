package collectors

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

// WindowsInstalledApp represents a third-party application from HKLM Uninstall registry keys.
type WindowsInstalledApp struct {
	DisplayName    string `json:"DisplayName"`
	DisplayVersion string `json:"DisplayVersion"`
	Publisher      string `json:"Publisher"`
}

// ParseWindowsThirdPartyAppsJSON parses JSON emitted by read-only Uninstall registry queries.
func ParseWindowsThirdPartyAppsJSON(raw []byte, arch string) []protocol.PackageItem {
	var items []WindowsInstalledApp
	if err := json.Unmarshal(raw, &items); err != nil {
		// Handle PowerShell ConvertTo-Json single-object quirk.
		var single WindowsInstalledApp
		if err2 := json.Unmarshal(raw, &single); err2 != nil {
			return nil
		}
		items = []WindowsInstalledApp{single}
	}
	var out []protocol.PackageItem
	for _, it := range items {
		name := strings.TrimSpace(it.DisplayName)
		ver := strings.TrimSpace(it.DisplayVersion)
		if name == "" || ver == "" {
			continue
		}
		purl := truncate(fmt.Sprintf("pkg:generic/%s@%s?ecosystem=windows_app", name, ver), 512)
		out = append(out, protocol.PackageItem{
			Ecosystem:    "windows_app",
			Name:         truncate(name, 255),
			Version:      truncate(ver, 128),
			Architecture: normArch(arch),
			Source:       truncate(it.Publisher, 128),
			PURL:         &purl,
		})
	}
	return out
}

// MissingWindowsUpdate represents an unapplied update returned by Windows Update Agent (WUA).
type MissingWindowsUpdate struct {
	Title        string   `json:"Title"`
	KBArticleIDs []string `json:"KBArticleIDs"`
	Severity     string   `json:"MsrcSeverity"`
	Product      string   `json:"Product"`
}

// ParseWUAMissingUpdatesJSON parses read-only WUA searcher JSON into normalized KB records.
func ParseWUAMissingUpdatesJSON(raw []byte) []MissingWindowsUpdate {
	var items []MissingWindowsUpdate
	if err := json.Unmarshal(raw, &items); err != nil {
		var single MissingWindowsUpdate
		if err2 := json.Unmarshal(raw, &single); err2 != nil {
			return nil
		}
		items = []MissingWindowsUpdate{single}
	}
	for i := range items {
		for j := range items[i].KBArticleIDs {
			kb := strings.ToUpper(strings.TrimSpace(items[i].KBArticleIDs[j]))
			if kb != "" && !strings.HasPrefix(kb, "KB") {
				kb = "KB" + kb
			}
			items[i].KBArticleIDs[j] = kb
		}
	}
	return items
}

// MatchMicrosoftProductToKB returns missing KB IDs matching a Microsoft product name substring.
func MatchMicrosoftProductToKB(product string, updates []MissingWindowsUpdate) []string {
	want := strings.ToLower(strings.TrimSpace(product))
	if want == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, u := range updates {
		haystack := strings.ToLower(u.Product + " " + u.Title)
		if !strings.Contains(haystack, want) {
			continue
		}
		for _, kb := range u.KBArticleIDs {
			if kb == "" {
				continue
			}
			if _, ok := seen[kb]; !ok {
				seen[kb] = struct{}{}
				out = append(out, kb)
			}
		}
	}
	return out
}
