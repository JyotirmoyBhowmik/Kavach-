package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

func winTestEnv(t *testing.T, fixtureDir string) Env {
	t.Helper()
	data, err := LoadWindowsFixturesFromDir(fixtureDir)
	if err != nil {
		t.Fatalf("LoadWindowsFixturesFromDir(%s): %v", fixtureDir, err)
	}
	return Env{
		Platform: "windows",
		WinData:  data,
		GoArch:   "amd64",
		Now:      func() time.Time { return time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC) },
		Interfaces: func() ([]net.Interface, error) {
			return []net.Interface{
				{Name: "Ethernet0", Flags: net.FlagUp, HardwareAddr: net.HardwareAddr{0x00, 0x15, 0x5d, 0x10, 0x20, 0x30}},
			}, nil
		},
		AddrsForIf: func(net.Interface) ([]net.Addr, error) {
			_, ipNet, _ := net.ParseCIDR("10.50.10.25/24")
			return []net.Addr{ipNet}, nil
		},
	}
}

func TestWindows11CollectorsAndSecurityPosturePass(t *testing.T) {
	env := winTestEnv(t, filepath.Join("testdata", "win11"))
	opts := DefaultWindowsOptions(false)
	res, err := CollectAll(context.Background(), env, opts, 1)
	if err != nil {
		t.Fatalf("CollectAll windows failed: %v", err)
	}
	snap := res.Snapshot

	// 1. OS & UBR build check (including Windows 11 registry ProductName="Windows 10 Enterprise" normalization)
	if snap.OS.Family != "windows" || snap.OS.Name != "windows_11" || snap.OS.Version != "10.0.22631.4317" {
		t.Fatalf("unexpected Windows 11 OS info: %+v", snap.OS)
	}
	if snap.KernelBuild.BuildNumber == nil || *snap.KernelBuild.BuildNumber != "22631" {
		t.Fatalf("expected build_number=22631, got %v", snap.KernelBuild.BuildNumber)
	}
	if snap.KernelBuild.PatchLevel == nil || *snap.KernelBuild.PatchLevel != "4317" {
		t.Fatalf("expected UBR patch_level=4317, got %v", snap.KernelBuild.PatchLevel)
	}

	// 2. Identity hashing check (raw MachineGuid must never leave host)
	rawSum := sha256.Sum256([]byte("8e3b9f10-4c22-4a89-b177-1029384756ab"))
	if snap.IdentitySignals.MachineIDSHA256 != hex.EncodeToString(rawSum[:]) {
		t.Fatalf("expected SHA-256 hashed MachineGuid, got %s", snap.IdentitySignals.MachineIDSHA256)
	}
	if snap.IdentitySignals.FQDN == nil || *snap.IdentitySignals.FQDN != "WIN11-FIN-WS01.corp.acme-fintech.internal" {
		t.Fatalf("unexpected FQDN: %v", snap.IdentitySignals.FQDN)
	}

	// 3. Packages: 64-bit Uninstall, 32-bit Uninstall, MSI Product, Appx, QFE + CBS Hotfixes; SystemComponent skipped; WUA omitted when false
	pkgByName := make(map[string]protocol.PackageItem)
	for _, p := range snap.Packages {
		pkgByName[p.Ecosystem+":"+p.Name] = p
	}
	if p, ok := pkgByName["windows_msi:Google Chrome"]; !ok || p.Architecture != "amd64" {
		t.Fatalf("expected 64-bit Chrome, got %+v ok=%v", p, ok)
	}
	if p, ok := pkgByName["windows_msi:7-Zip 24.08 (x86)"]; !ok || p.Architecture != "x86" {
		t.Fatalf("expected 32-bit 7-Zip x86, got %+v ok=%v", p, ok)
	}
	if _, ok := pkgByName["windows_msi:Internal Runtime Subcomponent"]; ok {
		t.Fatal("SystemComponent=1 should be filtered out")
	}
	if _, ok := pkgByName["windows_msi:Microsoft Visual C++ 2022 X64 Minimum Runtime"]; !ok {
		t.Fatal("expected MSI product Visual C++ runtime")
	}
	if _, ok := pkgByName["windows_appx:Microsoft.WindowsTerminal"]; !ok {
		t.Fatal("expected windows_appx Microsoft.WindowsTerminal")
	}
	if _, ok := pkgByName["windows_update:KB5044284"]; !ok {
		t.Fatal("expected QFE KB5044284")
	}
	if _, ok := pkgByName["windows_update:KB5044033"]; !ok {
		t.Fatal("expected CBS KB5044033")
	}
	for _, p := range snap.Packages {
		if p.Source == "wua_missing" {
			t.Fatalf("unexpected WUA missing update when IncludeWUA=false: %+v", p)
		}
	}

	// 4. Listening ports & process names + loopback detection
	var saw135, saw50051 bool
	for _, port := range snap.ListeningPorts {
		if port.Port == 135 && port.ProcessName != nil && *port.ProcessName == "svchost.exe" && !port.LoopbackOnly {
			saw135 = true
		}
		if port.Port == 50051 && port.LoopbackOnly {
			saw50051 = true
		}
	}
	if !saw135 || !saw50051 {
		t.Fatalf("unexpected listening ports: %+v", snap.ListeningPorts)
	}

	// 5. Services: CLI args stripped cleanly on both quoted and unquoted Windows paths
	svcMap := make(map[string]protocol.ServiceItem)
	for _, s := range snap.Services {
		svcMap[s.Name] = s
	}
	wd := svcMap["WinDefend"]
	if wd.BinaryPath == nil || *wd.BinaryPath != `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe` {
		t.Fatalf("expected quoted Windows binary path with args stripped, got %v", wd.BinaryPath)
	}
	fw := svcMap["mpssvc"]
	if fw.BinaryPath == nil || *fw.BinaryPath != `C:\Windows\system32\svchost.exe` {
		t.Fatalf("expected unquoted Windows binary path with args stripped, got %v", fw.BinaryPath)
	}

	// 6. Security checks pass on hardened Win11; WUA is not_applicable
	chkMap := make(map[string]protocol.ConfigCheckItem)
	for _, c := range snap.ConfigurationChecks {
		chkMap[c.CheckID] = c
	}
	for _, id := range []string{
		"KAVACH-WIN-DEF-001",
		"KAVACH-WIN-FW-001",
		"KAVACH-WIN-ENC-001",
		"KAVACH-WIN-SMB-001",
		"KAVACH-WIN-PWD-001",
		"KAVACH-WIN-UAC-001",
	} {
		if chkMap[id].Status != "pass" {
			t.Fatalf("expected %s=pass on hardened win11, got %+v", id, chkMap[id])
		}
	}
	if chkMap["KAVACH-WIN-WUA-001"].Status != "not_applicable" {
		t.Fatalf("expected WUA check not_applicable when disabled, got %+v", chkMap["KAVACH-WIN-WUA-001"])
	}

	// 7. Enable WUA opt-in and verify missing KB + delta detection
	optsWUA := DefaultWindowsOptions(true)
	res2, err := CollectAll(context.Background(), env, optsWUA, 2)
	if err != nil {
		t.Fatalf("CollectAll WUA failed: %v", err)
	}
	var foundMissing bool
	for _, p := range res2.Snapshot.Packages {
		if p.Ecosystem == "windows_update" && p.Source == "wua_missing" && p.Version == "missing:critical" {
			foundMissing = true
		}
	}
	if !foundMissing {
		t.Fatal("expected missing KB5045594 package when IncludeWUA=true")
	}
	chkWUA := make(map[string]protocol.ConfigCheckItem)
	for _, c := range res2.Snapshot.ConfigurationChecks {
		chkWUA[c.CheckID] = c
	}
	if chkWUA["KAVACH-WIN-WUA-001"].Status != "fail" {
		t.Fatalf("expected KAVACH-WIN-WUA-001=fail with 1 missing update, got %+v", chkWUA["KAVACH-WIN-WUA-001"])
	}

	delta, changed, derr := protocol.ComputeDelta(snap, res2.Snapshot)
	if derr != nil || !changed || delta.Packages == nil || len(delta.Packages.Added) != 1 {
		t.Fatalf("expected delta with 1 added WUA update, changed=%v derr=%v delta=%+v", changed, derr, delta)
	}
}

func TestWindowsServer2022PostureFailures(t *testing.T) {
	env := winTestEnv(t, filepath.Join("testdata", "winserver2022"))
	res, err := CollectAll(context.Background(), env, DefaultWindowsOptions(false), 1)
	if err != nil {
		t.Fatalf("CollectAll server 2022 failed: %v", err)
	}
	if res.Snapshot.OS.Name != "windows_server_2022" || res.Snapshot.OS.Version != "10.0.20348.2762" {
		t.Fatalf("unexpected Server 2022 OS: %+v", res.Snapshot.OS)
	}
	chkMap := make(map[string]protocol.ConfigCheckItem)
	for _, c := range res.Snapshot.ConfigurationChecks {
		chkMap[c.CheckID] = c
	}
	for _, id := range []string{
		"KAVACH-WIN-DEF-001",
		"KAVACH-WIN-FW-001",
		"KAVACH-WIN-ENC-001",
		"KAVACH-WIN-SMB-001",
		"KAVACH-WIN-PWD-001",
		"KAVACH-WIN-UAC-001",
	} {
		if chkMap[id].Status != "fail" {
			t.Fatalf("expected %s=fail on unhardened Server 2022, got %+v", id, chkMap[id])
		}
	}
}

func TestWindowsRawOutputParsers(t *testing.T) {
	appxRaw, err := os.ReadFile(filepath.Join("testdata", "win11", "appx_raw.json"))
	if err != nil {
		t.Fatal(err)
	}
	appx := ParseWindowsAppxJSON(appxRaw)
	if len(appx) != 2 || appx[0].Name != "Microsoft.SecHealthUI" {
		t.Fatalf("unexpected Appx parse: %+v", appx)
	}

	hfRaw, err := os.ReadFile(filepath.Join("testdata", "win11", "hotfix_raw.json"))
	if err != nil {
		t.Fatal(err)
	}
	hfs := ParseWindowsHotfixJSON(hfRaw)
	if len(hfs) != 1 || hfs[0].HotFixID != "KB5044284" {
		t.Fatalf("unexpected single-object HotFix parse: %+v", hfs)
	}

	bdeRaw, err := os.ReadFile(filepath.Join("testdata", "win11", "manage_bde.txt"))
	if err != nil {
		t.Fatal(err)
	}
	bl := ParseManageBdeStatus(bdeRaw)
	if bl.ProtectionStatus != "on" || bl.EncryptionMethod != "XTS-AES 256" {
		t.Fatalf("unexpected BitLocker parse: %+v", bl)
	}
}
