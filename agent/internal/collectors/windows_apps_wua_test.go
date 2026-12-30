package collectors

import "testing"

func TestWindowsThirdPartyAppsAndWUA(t *testing.T) {
	appsRaw := []byte(`[
		{"DisplayName":"7-Zip 23.01 (x64)","DisplayVersion":"23.01","Publisher":"Igor Pavlov"},
		{"DisplayName":"Mozilla Firefox","DisplayVersion":"128.0","Publisher":"Mozilla"}
	]`)
	apps := ParseWindowsThirdPartyAppsJSON(appsRaw, "amd64")
	if len(apps) != 2 || apps[0].Ecosystem != "windows_app" || apps[0].Version != "23.01" {
		t.Fatalf("unexpected windows apps: %+v", apps)
	}

	wuaRaw := []byte(`[
		{"Title":"2026-12 Cumulative Update for Windows Server 2022","KBArticleIDs":["5036896"],"MsrcSeverity":"Critical","Product":"Windows Server 2022"}
	]`)
	updates := ParseWUAMissingUpdatesJSON(wuaRaw)
	if len(updates) != 1 || updates[0].KBArticleIDs[0] != "KB5036896" {
		t.Fatalf("unexpected WUA parse: %+v", updates)
	}

	kbs := MatchMicrosoftProductToKB("Windows Server 2022", updates)
	if len(kbs) != 1 || kbs[0] != "KB5036896" {
		t.Fatalf("unexpected KB match: %+v", kbs)
	}
}
