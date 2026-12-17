package protocol

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// NewUUIDv4 generates an RFC 4122 random UUID v4 using crypto/rand.
func NewUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("rand UUID: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// FormatIdempotencyKey builds a key matching [A-Za-z0-9._:@/-]{8,128}.
func FormatIdempotencyKey(agentID, kind string, seq int, payloadSHA256 string) string {
	shortDigest := payloadSHA256
	if len(shortDigest) > 16 {
		shortDigest = shortDigest[:16]
	}
	if agentID == "" {
		agentID = "pending"
	}
	raw := fmt.Sprintf("%s:%s:%d:%s", agentID, kind, seq, shortDigest)
	if len(raw) > 128 {
		return raw[:128]
	}
	return raw
}

// CanonicalSnapshotState is the timestamp-invariant state hashed into state_digest_sha256.
type canonicalState struct {
	OS          OSInfo            `json:"os"`
	Kernel      KernelBuildInfo   `json:"kernel"`
	Packages    []PackageItem     `json:"packages"`
	Ports       []ListeningPortItem `json:"ports"`
	Services    []ServiceItem     `json:"services"`
	Checks      []ConfigCheckItem `json:"checks"`
}

// ComputeStateDigest produces a deterministic SHA-256 hex digest over sorted OS, kernel,
// packages, listening ports, services, and config checks (ignoring volatile check timestamps).
func ComputeStateDigest(
	osInfo OSInfo,
	kernel KernelBuildInfo,
	packages []PackageItem,
	ports []ListeningPortItem,
	services []ServiceItem,
	checks []ConfigCheckItem,
) string {
	pkgs := append([]PackageItem(nil), packages...)
	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Ecosystem != pkgs[j].Ecosystem {
			return pkgs[i].Ecosystem < pkgs[j].Ecosystem
		}
		if pkgs[i].Name != pkgs[j].Name {
			return pkgs[i].Name < pkgs[j].Name
		}
		if pkgs[i].Version != pkgs[j].Version {
			return pkgs[i].Version < pkgs[j].Version
		}
		return pkgs[i].Architecture < pkgs[j].Architecture
	})

	pts := append([]ListeningPortItem(nil), ports...)
	sort.Slice(pts, func(i, j int) bool {
		if pts[i].Protocol != pts[j].Protocol {
			return pts[i].Protocol < pts[j].Protocol
		}
		if pts[i].BindAddress != pts[j].BindAddress {
			return pts[i].BindAddress < pts[j].BindAddress
		}
		return pts[i].Port < pts[j].Port
	})

	svcs := append([]ServiceItem(nil), services...)
	sort.Slice(svcs, func(i, j int) bool { return svcs[i].Name < svcs[j].Name })

	chks := make([]ConfigCheckItem, len(checks))
	for i, c := range checks {
		c.CheckedAt = nil // Exclude timestamp so unchanged posture produces identical digest.
		chks[i] = c
	}
	sort.Slice(chks, func(i, j int) bool {
		if chks[i].CheckID != chks[j].CheckID {
			return chks[i].CheckID < chks[j].CheckID
		}
		return chks[i].Benchmark < chks[j].Benchmark
	})

	state := canonicalState{
		OS:       osInfo,
		Kernel:   kernel,
		Packages: pkgs,
		Ports:    pts,
		Services: svcs,
		Checks:   chks,
	}
	raw, _ := json.Marshal(state)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ComputeDelta diffs two snapshots (prev -> next) into a compact InventoryDeltaRequest.
// Returns (delta, changed). If state digests match, changed is false.
func ComputeDelta(prev InventorySnapshotRequest, next InventorySnapshotRequest) (InventoryDeltaRequest, bool, error) {
	if prev.StateDigestSHA256 == next.StateDigestSHA256 {
		return InventoryDeltaRequest{}, false, nil
	}
	deltaID, err := NewUUIDv4()
	if err != nil {
		return InventoryDeltaRequest{}, false, err
	}

	delta := InventoryDeltaRequest{
		SchemaVersion:         SchemaVersion,
		Mode:                  "delta",
		SnapshotID:            deltaID,
		BaseSnapshotID:        prev.SnapshotID,
		BaseSequence:          prev.Sequence,
		Sequence:              next.Sequence,
		CollectedAt:           next.CollectedAt,
		BaseStateDigestSHA256: prev.StateDigestSHA256,
		NewStateDigestSHA256:  next.StateDigestSHA256,
	}

	if jsonEqual(prev.OS, next.OS) == false {
		osCopy := next.OS
		delta.OS = &osCopy
	}
	if jsonEqual(prev.KernelBuild, next.KernelBuild) == false {
		kCopy := next.KernelBuild
		delta.KernelBuild = &kCopy
	}

	if pkgDiff := diffPackages(prev.Packages, next.Packages); pkgDiff != nil {
		delta.Packages = pkgDiff
	}
	if portDiff := diffPorts(prev.ListeningPorts, next.ListeningPorts); portDiff != nil {
		delta.ListeningPorts = portDiff
	}
	if svcDiff := diffServices(prev.Services, next.Services); svcDiff != nil {
		delta.Services = svcDiff
	}
	if chkDiff := diffChecks(prev.ConfigurationChecks, next.ConfigurationChecks); chkDiff != nil {
		delta.ConfigurationChecks = chkDiff
	}

	return delta, true, nil
}

func jsonEqual(a, b any) bool {
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}

func pkgKey(p PackageItem) string {
	return strings.Join([]string{p.Ecosystem, p.Name, p.Version, p.Architecture}, "\x00")
}

func diffPackages(prev, next []PackageItem) *PackageSectionDiff {
	pm := make(map[string]PackageItem, len(prev))
	for _, p := range prev {
		pm[pkgKey(p)] = p
	}
	nm := make(map[string]PackageItem, len(next))
	diff := &PackageSectionDiff{
		Added:   []PackageItem{},
		Updated: []PackageItem{},
		Removed: []PackageItem{},
	}
	for _, p := range next {
		k := pkgKey(p)
		nm[k] = p
		old, ok := pm[k]
		if !ok {
			diff.Added = append(diff.Added, p)
		} else if !jsonEqual(old, p) {
			diff.Updated = append(diff.Updated, p)
		}
	}
	for k, old := range prevMapIter(prev, pkgKey) {
		if _, ok := nm[k]; !ok {
			diff.Removed = append(diff.Removed, old)
		}
	}
	if len(diff.Added) == 0 && len(diff.Updated) == 0 && len(diff.Removed) == 0 {
		return nil
	}
	return diff
}

func portKey(p ListeningPortItem) string {
	return fmt.Sprintf("%s\x00%s\x00%d", p.Protocol, p.BindAddress, p.Port)
}

func diffPorts(prev, next []ListeningPortItem) *PortSectionDiff {
	pm := make(map[string]ListeningPortItem, len(prev))
	for _, p := range prev {
		pm[portKey(p)] = p
	}
	nm := make(map[string]ListeningPortItem, len(next))
	diff := &PortSectionDiff{
		Added:   []ListeningPortItem{},
		Updated: []ListeningPortItem{},
		Removed: []ListeningPortItem{},
	}
	for _, p := range next {
		k := portKey(p)
		nm[k] = p
		old, ok := pm[k]
		if !ok {
			diff.Added = append(diff.Added, p)
		} else if !jsonEqual(old, p) {
			diff.Updated = append(diff.Updated, p)
		}
	}
	for k, old := range prevMapIter(prev, portKey) {
		if _, ok := nm[k]; !ok {
			diff.Removed = append(diff.Removed, old)
		}
	}
	if len(diff.Added) == 0 && len(diff.Updated) == 0 && len(diff.Removed) == 0 {
		return nil
	}
	return diff
}

func svcKey(s ServiceItem) string { return s.Name }

func diffServices(prev, next []ServiceItem) *ServiceSectionDiff {
	pm := make(map[string]ServiceItem, len(prev))
	for _, s := range prev {
		pm[svcKey(s)] = s
	}
	nm := make(map[string]ServiceItem, len(next))
	diff := &ServiceSectionDiff{
		Added:   []ServiceItem{},
		Updated: []ServiceItem{},
		Removed: []ServiceItem{},
	}
	for _, s := range next {
		k := svcKey(s)
		nm[k] = s
		old, ok := pm[k]
		if !ok {
			diff.Added = append(diff.Added, s)
		} else if !jsonEqual(old, s) {
			diff.Updated = append(diff.Updated, s)
		}
	}
	for k, old := range prevMapIter(prev, svcKey) {
		if _, ok := nm[k]; !ok {
			diff.Removed = append(diff.Removed, old)
		}
	}
	if len(diff.Added) == 0 && len(diff.Updated) == 0 && len(diff.Removed) == 0 {
		return nil
	}
	return diff
}

func checkKey(c ConfigCheckItem) string { return c.CheckID + "\x00" + c.Benchmark }

func diffChecks(prev, next []ConfigCheckItem) *ConfigCheckSectionDiff {
	pm := make(map[string]ConfigCheckItem, len(prev))
	for _, c := range prev {
		c.CheckedAt = nil
		pm[checkKey(c)] = c
	}
	nm := make(map[string]ConfigCheckItem, len(next))
	diff := &ConfigCheckSectionDiff{
		Added:   []ConfigCheckItem{},
		Updated: []ConfigCheckItem{},
		Removed: []ConfigCheckItem{},
	}
	for _, c := range next {
		cmp := c
		cmp.CheckedAt = nil
		k := checkKey(cmp)
		nm[k] = c
		old, ok := pm[k]
		if !ok {
			diff.Added = append(diff.Added, c)
		} else if !jsonEqual(old, cmp) {
			diff.Updated = append(diff.Updated, c)
		}
	}
	for k, old := range prevMapIter(prev, checkKey) {
		if _, ok := nm[k]; !ok {
			diff.Removed = append(diff.Removed, old)
		}
	}
	if len(diff.Added) == 0 && len(diff.Updated) == 0 && len(diff.Removed) == 0 {
		return nil
	}
	return diff
}

func prevMapIter[T any](items []T, keyFn func(T) string) map[string]T {
	out := make(map[string]T, len(items))
	for _, item := range items {
		out[keyFn(item)] = item
	}
	return out
}
