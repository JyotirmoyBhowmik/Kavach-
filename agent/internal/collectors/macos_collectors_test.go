package collectors

import "testing"

func TestMacOSCollectorsAndPosture(t *testing.T) {
	swVers := []byte("ProductName:\t\tmacOS\nProductVersion:\t\t14.6.1\nBuildVersion:\t\t23G93\n")
	fde := []byte("FileVault is On.\n")
	fw := []byte("Firewall is enabled. (State = 1)\n")
	sip := []byte("System Integrity Protection status: enabled.\n")
	spctl := []byte("assessments enabled\n")

	posture := ParseMacOSPosture(swVers, fde, fw, sip, spctl)
	if posture.OSVersion != "14.6.1" || posture.OSBuild != "23G93" {
		t.Fatalf("unexpected os version/build: %+v", posture)
	}
	if posture.FileVaultEnabled == nil || !*posture.FileVaultEnabled {
		t.Errorf("expected FileVault enabled")
	}
	if posture.FirewallEnabled == nil || !*posture.FirewallEnabled {
		t.Errorf("expected Firewall enabled")
	}
	if posture.SIPEnabled == nil || !*posture.SIPEnabled {
		t.Errorf("expected SIP enabled")
	}
	if posture.GatekeeperActive == nil || !*posture.GatekeeperActive {
		t.Errorf("expected Gatekeeper active")
	}

	brew := ParseHomebrewList([]byte("openssl@3 3.3.1\ncurl 8.8.0\n"), "arm64", false)
	if len(brew) != 2 || brew[0].Name != "openssl@3" || brew[0].Version != "3.3.1" {
		t.Fatalf("unexpected brew parse: %+v", brew)
	}

	plist := []byte("<key>CFBundleName</key>\n<string>Firefox</string>\n<key>CFBundleShortVersionString</key>\n<string>128.0</string>\n")
	name, ver := ParseMacOSInfoPlist(plist)
	if name != "Firefox" || ver != "128.0" {
		t.Fatalf("unexpected plist parse: %q %q", name, ver)
	}
}
