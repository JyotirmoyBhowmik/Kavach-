package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtureEnv(t *testing.T, distro string) Env {
	t.Helper()
	root := filepath.Join("testdata", distro)
	env := DefaultEnv()
	env.RootDir = root
	env.GoArch = "amd64"
	env.Hostname = func() (string, error) { return distro + "-host.internal", nil }
	env.Interfaces = nil
	env.LookPath = func(string) (string, error) { return "", os.ErrNotExist }
	env.Now = func() time.Time { return time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC) }
	return env
}

func TestDebian12Collectors(t *testing.T) {
	env := fixtureEnv(t, "debian12")
	res, err := CollectAll(context.Background(), env, DefaultOptions(true, true), 1)
	if err != nil {
		t.Fatal(err)
	}
	s := res.Snapshot
	if s.OS.Name != "debian" || s.OS.Version != "12" || s.KernelBuild.Release != "6.1.0-28-amd64" {
		t.Fatalf("unexpected Debian OS/kernel: %+v %+v", s.OS, s.KernelBuild)
	}
	expectedHash := sha256.Sum256([]byte("10293847561029384756102938475610"))
	if s.IdentitySignals.MachineIDSHA256 != hex.EncodeToString(expectedHash[:]) {
		t.Fatalf("machine_id_sha256 mismatch: %s", s.IdentitySignals.MachineIDSHA256)
	}
	if len(s.Packages) != 2 {
		t.Fatalf("expected 2 installed deb packages (excluding deinstalled), got %d: %+v", len(s.Packages), s.Packages)
	}
	if s.Packages[0].Name != "libcurl4" || s.Packages[0].Source != "curl" {
		t.Fatalf("unexpected source extraction for libcurl4: %+v", s.Packages[0])
	}
	if s.Packages[1].Name != "openssl" || s.Packages[1].Source != "openssl" {
		t.Fatalf("unexpected source extraction for openssl: %+v", s.Packages[1])
	}
	if len(s.ListeningPorts) != 3 {
		t.Fatalf("expected 3 listening ports (tcp 443, tcp 53, tcp6 8080), got %d: %+v", len(s.ListeningPorts), s.ListeningPorts)
	}
	for _, chk := range s.ConfigurationChecks {
		if chk.Status != "pass" {
			t.Fatalf("expected hardened Debian check %s to pass, got %s (%v)", chk.CheckID, chk.Status, chk.ObservedSummary)
		}
	}
}

func TestUbuntu2404WithSnapFlatpakAndInsecureSSH(t *testing.T) {
	env := fixtureEnv(t, "ubuntu2404")
	res, err := CollectAll(context.Background(), env, DefaultOptions(true, true), 1)
	if err != nil {
		t.Fatal(err)
	}
	s := res.Snapshot
	if s.OS.Name != "ubuntu" || s.OS.Version != "24.04" {
		t.Fatalf("unexpected Ubuntu OS: %+v", s.OS)
	}
	ecosystems := map[string]int{}
	for _, p := range s.Packages {
		ecosystems[p.Ecosystem]++
	}
	if ecosystems["deb"] != 2 || ecosystems["snap"] != 2 || ecosystems["flatpak"] != 2 {
		t.Fatalf("expected deb=2 snap=2 flatpak=2, got %+v", ecosystems)
	}
	statusByID := map[string]string{}
	for _, c := range s.ConfigurationChecks {
		statusByID[c.CheckID] = c.Status
	}
	if statusByID["KAVACH-LIN-SSH-001"] != "fail" || statusByID["KAVACH-LIN-SSH-002"] != "fail" {
		t.Fatalf("expected insecure SSH checks to fail, got %+v", statusByID)
	}
	if statusByID["KAVACH-LIN-FW-001"] != "pass" {
		t.Fatalf("expected ufw firewall check to pass, got %+v", statusByID)
	}
}

func TestRocky9RPMAndSystemd(t *testing.T) {
	env := fixtureEnv(t, "rocky9")
	res, err := CollectAll(context.Background(), env, DefaultOptions(false, false), 1)
	if err != nil {
		t.Fatal(err)
	}
	s := res.Snapshot
	if s.OS.Name != "rocky" || s.OS.Version != "9.4" {
		t.Fatalf("unexpected Rocky OS: %+v", s.OS)
	}
	if len(s.Packages) != 3 {
		t.Fatalf("expected 3 rpm packages (gpg-pubkey skipped), got %d", len(s.Packages))
	}
	foundNginx := false
	for _, svc := range s.Services {
		if svc.Name == "nginx" {
			foundNginx = true
			if svc.BinaryPath == nil || *svc.BinaryPath != "/usr/sbin/nginx" {
				t.Fatalf("expected stripped BinaryPath /usr/sbin/nginx (no CLI args), got %v", svc.BinaryPath)
			}
			if svc.Status != "running" || svc.StartMode != "auto" {
				t.Fatalf("unexpected nginx service state: %+v", svc)
			}
		}
	}
	if !foundNginx {
		t.Fatal("expected nginx systemd service")
	}
	for _, c := range s.ConfigurationChecks {
		if c.CheckID == "KAVACH-LIN-UPD-001" && c.Status != "pass" {
			t.Fatalf("expected dnf-automatic check pass, got %+v", c)
		}
	}
}

func TestAlpine320APKAndOpenRC(t *testing.T) {
	env := fixtureEnv(t, "alpine320")
	res, err := CollectAll(context.Background(), env, DefaultOptions(false, false), 1)
	if err != nil {
		t.Fatal(err)
	}
	s := res.Snapshot
	if s.OS.Name != "alpine" || s.OS.Version != "3.20.3" {
		t.Fatalf("unexpected Alpine OS: %+v", s.OS)
	}
	if len(s.Packages) != 2 || s.Packages[0].Ecosystem != "apk" || s.Packages[0].Source != "openssl" {
		t.Fatalf("unexpected Alpine apk packages: %+v", s.Packages)
	}
	svcStatus := map[string]string{}
	for _, svc := range s.Services {
		svcStatus[svc.Name] = svc.Status
	}
	if svcStatus["sshd"] != "running" || svcStatus["crond"] != "stopped" {
		t.Fatalf("unexpected OpenRC services: %+v", svcStatus)
	}
	for _, c := range s.ConfigurationChecks {
		if c.CheckID == "KAVACH-LIN-ENC-001" && c.Status != "not_applicable" {
			t.Fatalf("expected overlay container rootfs disk encryption check to be not_applicable, got %+v", c)
		}
	}
}

func TestListeningPortsResolvesProcSocketInodes(t *testing.T) {
	tmpRoot := t.TempDir()
	procNet := filepath.Join(tmpRoot, "proc", "net")
	fdDir := filepath.Join(tmpRoot, "proc", "4242", "fd")
	if err := os.MkdirAll(procNet, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tcpFixture := "  sl  local_address rem_address st tx rx tr tm retrnsmt uid timeout inode\n" +
		"   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 998877 1 0\n"
	if err := os.WriteFile(filepath.Join(procNet, "tcp"), []byte(tcpFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpRoot, "proc", "4242", "comm"), []byte("caddy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[998877]", filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}

	env := DefaultEnv()
	env.RootDir = tmpRoot
	ports, err := CollectListeningPorts(env)
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 1 || ports[0].Port != 443 || ports[0].PID == nil || *ports[0].PID != 4242 || ports[0].ProcessName == nil || *ports[0].ProcessName != "caddy" {
		t.Fatalf("unexpected resolved listening port: %+v", ports)
	}
	if strings.Contains(*ports[0].ProcessName, " ") {
		t.Fatal("process_name must be basename without args")
	}
}
