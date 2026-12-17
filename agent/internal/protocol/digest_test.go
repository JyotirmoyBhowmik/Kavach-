package protocol

import "testing"

func TestComputeStateDigestIgnoresOrderAndCheckTimestamps(t *testing.T) {
	ts1 := "2026-12-17T10:00:00Z"
	ts2 := "2026-12-17T10:15:00Z"
	osInfo := OSInfo{Family: "linux", Name: "debian", Version: "12", Arch: "amd64"}
	kern := KernelBuildInfo{Release: "6.1.0-25-amd64"}

	d1 := ComputeStateDigest(
		osInfo,
		kern,
		[]PackageItem{
			{Ecosystem: "deb", Name: "zsh", Version: "5.9", Architecture: "amd64", Source: "zsh"},
			{Ecosystem: "deb", Name: "bash", Version: "5.2", Architecture: "amd64", Source: "bash"},
		},
		[]ListeningPortItem{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22}},
		[]ServiceItem{{Name: "ssh", Status: "running", StartMode: "auto"}},
		[]ConfigCheckItem{{CheckID: "KAVACH-LIN-SSH-001", Benchmark: "kavach_linux_baseline", Title: "SSH root", Status: "pass", CheckedAt: &ts1}},
	)
	d2 := ComputeStateDigest(
		osInfo,
		kern,
		[]PackageItem{
			{Ecosystem: "deb", Name: "bash", Version: "5.2", Architecture: "amd64", Source: "bash"},
			{Ecosystem: "deb", Name: "zsh", Version: "5.9", Architecture: "amd64", Source: "zsh"},
		},
		[]ListeningPortItem{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22}},
		[]ServiceItem{{Name: "ssh", Status: "running", StartMode: "auto"}},
		[]ConfigCheckItem{{CheckID: "KAVACH-LIN-SSH-001", Benchmark: "kavach_linux_baseline", Title: "SSH root", Status: "pass", CheckedAt: &ts2}},
	)
	if d1 != d2 || len(d1) != 64 {
		t.Fatalf("expected identical 64-hex digests, got %s vs %s", d1, d2)
	}
}

func TestComputeDeltaDetectsChangesAndNoop(t *testing.T) {
	osInfo := OSInfo{Family: "linux", Name: "ubuntu", Version: "24.04", Arch: "amd64"}
	kern := KernelBuildInfo{Release: "6.8.0-45-generic"}
	p1 := []PackageItem{{Ecosystem: "deb", Name: "openssl", Version: "3.0.13", Architecture: "amd64", Source: "openssl"}}
	d1 := ComputeStateDigest(osInfo, kern, p1, nil, nil, nil)
	snap1 := InventorySnapshotRequest{
		SchemaVersion:     SchemaVersion,
		Mode:              "full",
		SnapshotID:        "11111111-1111-4111-8111-111111111111",
		Sequence:          1,
		CollectedAt:       "2026-12-17T10:00:00Z",
		OS:                osInfo,
		KernelBuild:       kern,
		Packages:          p1,
		StateDigestSHA256: d1,
	}

	if _, changed, err := ComputeDelta(snap1, snap1); err != nil || changed {
		t.Fatalf("expected unchanged snapshot to emit changed=false, got changed=%v err=%v", changed, err)
	}

	p2 := append(p1, PackageItem{Ecosystem: "deb", Name: "curl", Version: "8.5.0", Architecture: "amd64", Source: "curl"})
	snap2 := snap1
	snap2.Sequence = 2
	snap2.Packages = p2
	snap2.StateDigestSHA256 = ComputeStateDigest(osInfo, kern, p2, nil, nil, nil)

	delta, changed, err := ComputeDelta(snap1, snap2)
	if err != nil || !changed {
		t.Fatalf("expected delta changed=true, err=%v", err)
	}
	if delta.Packages == nil || len(delta.Packages.Added) != 1 || delta.Packages.Added[0].Name != "curl" {
		t.Fatalf("unexpected delta packages diff: %+v", delta.Packages)
	}
}
