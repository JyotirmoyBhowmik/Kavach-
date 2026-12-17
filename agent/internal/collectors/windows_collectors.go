package collectors

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

const windowsBaselineBenchmark = "kavach_windows_baseline"

var (
	kbRegex          = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(KB\d{6,8})(?:$|[^0-9])`)
	nonSlugCharRegex = regexp.MustCompile(`[^a-z0-9._-]+`)
)

func collectWindowsOSAndKernel(env Env, data *WindowsHostData) (protocol.OSInfo, protocol.KernelBuildInfo, error) {
	arch := normArch(env.GoArch)
	if arch != "amd64" && arch != "arm64" {
		arch = "amd64"
	}

	if data == nil {
		return protocol.OSInfo{
			Family:  "windows",
			Name:    "windows",
			Version: "unknown",
			Arch:    arch,
		}, protocol.KernelBuildInfo{Release: "unknown"}, fmt.Errorf("windows host data unavailable")
	}

	cv := data.CurrentVersion
	major := cv.CurrentMajorVersionNumber
	if major <= 0 {
		major = 10
	}
	minor := cv.CurrentMinorVersionNumber

	buildNum := strings.TrimSpace(cv.CurrentBuildNumber)
	buildInt, _ := strconv.Atoi(buildNum)

	// Windows 11 keeps ProductName as "Windows 10 ..." in registry; normalize via build >= 22000 for client SKUs.
	osName := normalizeWindowsOSName(cv.ProductName, cv.EditionID, buildInt)
	fullVersion := fmt.Sprintf("%d.%d.%s", major, minor, buildNum)
	if buildNum == "" {
		fullVersion = fmt.Sprintf("%d.%d", major, minor)
	}
	if cv.UBR > 0 && buildNum != "" {
		fullVersion = fmt.Sprintf("%d.%d.%s.%d", major, minor, buildNum, cv.UBR)
	}

	dispVer := strings.TrimSpace(cv.DisplayVersion)
	if dispVer == "" {
		dispVer = strings.TrimSpace(cv.ReleaseID)
	}

	cpeArch := "x64"
	if arch == "arm64" {
		cpeArch = "arm64"
	}
	cpe := fmt.Sprintf("cpe:2.3:o:microsoft:%s:%s:%s:*:*:*:*:%s:*",
		osName,
		fallbackIfEmpty(strings.ToLower(dispVer), "*"),
		fullVersion,
		cpeArch,
	)

	osInfo := protocol.OSInfo{
		Family:   "windows",
		Name:     truncate(osName, 80),
		Version:  truncate(fullVersion, 64),
		Codename: strPtr(dispVer),
		Arch:     arch,
		CPE:      strPtr(cpe),
	}

	kernelRel := fmt.Sprintf("%d.%d.%s", major, minor, fallbackIfEmpty(buildNum, "0"))
	prettyVer := strings.TrimSpace(cv.ProductName)
	if buildInt >= 22000 && strings.Contains(strings.ToLower(prettyVer), "windows 10") && !strings.Contains(strings.ToLower(prettyVer), "server") {
		prettyVer = strings.Replace(prettyVer, "Windows 10", "Windows 11", 1)
	}
	if dispVer != "" {
		prettyVer = strings.TrimSpace(prettyVer + " " + dispVer)
	}
	if buildNum != "" {
		if cv.UBR > 0 {
			prettyVer = fmt.Sprintf("%s (Build %s.%d)", prettyVer, buildNum, cv.UBR)
		} else {
			prettyVer = fmt.Sprintf("%s (Build %s)", prettyVer, buildNum)
		}
	}

	var patchLevel *string
	if cv.UBR > 0 {
		p := strconv.Itoa(cv.UBR)
		patchLevel = &p
	}

	kInfo := protocol.KernelBuildInfo{
		Release:     truncate(kernelRel, 128),
		Version:     strPtr(prettyVer),
		BuildNumber: strPtr(buildNum),
		PatchLevel:  patchLevel,
	}
	return osInfo, kInfo, nil
}

func normalizeWindowsOSName(productName, editionID string, buildInt int) string {
	lower := strings.ToLower(strings.TrimSpace(productName))
	switch {
	case strings.Contains(lower, "server 2025"):
		return "windows_server_2025"
	case strings.Contains(lower, "server 2022"):
		return "windows_server_2022"
	case strings.Contains(lower, "server 2019"):
		return "windows_server_2019"
	case strings.Contains(lower, "server 2016"):
		return "windows_server_2016"
	case strings.Contains(lower, "server"):
		if buildInt >= 26100 {
			return "windows_server_2025"
		}
		if buildInt >= 20348 {
			return "windows_server_2022"
		}
		if buildInt >= 17763 {
			return "windows_server_2019"
		}
		return "windows_server"
	case strings.Contains(lower, "windows 11") || buildInt >= 22000:
		return "windows_11"
	case strings.Contains(lower, "windows 10"):
		return "windows_10"
	default:
		_ = editionID
		return "windows"
	}
}

func collectWindowsIdentity(env Env, data *WindowsHostData) protocol.IdentitySignals {
	hostname := "unknown-win-host"
	if data != nil && strings.TrimSpace(data.Identity.Hostname) != "" {
		hostname = truncate(strings.TrimSpace(data.Identity.Hostname), 255)
	} else if env.Hostname != nil {
		if h, err := env.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			hostname = truncate(strings.TrimSpace(h), 255)
		}
	}

	var fqdn *string
	if data != nil && strings.TrimSpace(data.Identity.Domain) != "" {
		f := truncate(hostname+"."+strings.TrimSpace(data.Identity.Domain), 255)
		fqdn = &f
	} else if strings.Contains(hostname, ".") {
		f := hostname
		fqdn = &f
	}

	rawMachineID := ""
	var biosUUID *string
	bootID := "unknown"
	if data != nil {
		rawMachineID = strings.TrimSpace(data.Identity.MachineGuid)
		if u := strings.TrimSpace(data.Identity.BIOSSystemUUID); u != "" {
			biosUUID = strPtr(u)
		}
		if b := strings.TrimSpace(data.Identity.BootID); b != "" {
			bootID = truncate(b, 64)
		}
	}
	if rawMachineID == "" {
		rawMachineID = hostname
		if biosUUID != nil {
			rawMachineID = *biosUUID + ":" + hostname
		}
	}
	sum := sha256.Sum256([]byte(rawMachineID))
	machineHash := hex.EncodeToString(sum[:])

	macs, ips := collectNetworkSignals(env)
	return protocol.IdentitySignals{
		Hostname:        hostname,
		FQDN:            fqdn,
		MachineIDSHA256: machineHash,
		BIOSSystemUUID:  biosUUID,
		BootID:          bootID,
		MACAddresses:    macs,
		PrimaryIPs:      ips,
	}
}

func collectWindowsPackages(data *WindowsHostData, ecosystems []string, includeWUA bool) ([]protocol.PackageItem, []string) {
	if data == nil {
		return []protocol.PackageItem{}, []string{"windows_data_unavailable"}
	}
	allowed := make(map[string]bool)
	if len(ecosystems) == 0 {
		allowed["windows_msi"] = true
		allowed["windows_appx"] = true
		allowed["windows_update"] = true
	} else {
		for _, e := range ecosystems {
			allowed[e] = true
		}
	}

	var all []protocol.PackageItem
	var warnings []string

	if allowed["windows_msi"] {
		// 1. Uninstall registry keys (both 64-bit and 32-bit views)
		seenNames := make(map[string]bool)
		for _, u := range data.Uninstall {
			if u.SystemComponent == 1 || u.ParentKeyName != "" {
				continue
			}
			name := strings.TrimSpace(u.DisplayName)
			if name == "" {
				continue
			}
			ver := fallbackIfEmpty(strings.TrimSpace(u.DisplayVersion), "unknown")
			arch := "amd64"
			if strings.EqualFold(u.RegistryView, "32bit") {
				arch = "x86"
			}
			src := fallbackIfEmpty(strings.TrimSpace(u.Publisher), "registry_"+fallbackIfEmpty(u.RegistryView, "64bit"))
			if u.WindowsInstaller == 1 {
				src = fallbackIfEmpty(strings.TrimSpace(u.Publisher), "msi")
			}
			purl := fmt.Sprintf("pkg:generic/%s@%s?arch=%s", slugifyPURL(name), ver, arch)
			item := protocol.PackageItem{
				Ecosystem:    "windows_msi",
				Name:         truncate(name, 255),
				Version:      truncate(ver, 128),
				Architecture: truncate(arch, 32),
				Source:       truncate(src, 128),
				PURL:         strPtr(truncate(purl, 512)),
			}
			all = append(all, item)
			seenNames[strings.ToLower(name)+"\x00"+strings.ToLower(ver)] = true
		}

		// 2. MSI Products (HKLM\SOFTWARE\Classes\Installer\Products) not already captured in Uninstall
		for _, m := range data.MSIProducts {
			name := strings.TrimSpace(m.ProductName)
			if name == "" {
				continue
			}
			ver := fallbackIfEmpty(strings.TrimSpace(m.VersionString), "unknown")
			if seenNames[strings.ToLower(name)+"\x00"+strings.ToLower(ver)] {
				continue
			}
			arch := fallbackIfEmpty(strings.ToLower(strings.TrimSpace(m.Architecture)), "amd64")
			if arch == "x64" {
				arch = "amd64"
			}
			src := fallbackIfEmpty(strings.TrimSpace(m.Publisher), "msi_installer")
			purl := fmt.Sprintf("pkg:generic/%s@%s?arch=%s", slugifyPURL(name), ver, arch)
			all = append(all, protocol.PackageItem{
				Ecosystem:    "windows_msi",
				Name:         truncate(name, 255),
				Version:      truncate(ver, 128),
				Architecture: truncate(arch, 32),
				Source:       truncate(src, 128),
				PURL:         strPtr(truncate(purl, 512)),
			})
		}
	}

	if allowed["windows_appx"] {
		for _, ap := range data.AppxPackages {
			name := strings.TrimSpace(ap.Name)
			if name == "" {
				continue
			}
			ver := fallbackIfEmpty(strings.TrimSpace(ap.Version), "0.0.0.0")
			arch := normalizeWindowsAppxArch(ap.Architecture)
			src := fallbackIfEmpty(strings.TrimSpace(ap.Publisher), "microsoft_store")
			purl := fmt.Sprintf("pkg:generic/%s@%s?arch=%s", slugifyPURL(name), ver, arch)
			all = append(all, protocol.PackageItem{
				Ecosystem:    "windows_appx",
				Name:         truncate(name, 255),
				Version:      truncate(ver, 128),
				Architecture: truncate(arch, 32),
				Source:       truncate(src, 128),
				PURL:         strPtr(truncate(purl, 512)),
			})
		}
	}

	if allowed["windows_update"] {
		kbSeen := make(map[string]bool)
		// 1. Installed updates from Win32_QuickFixEngineering / Get-HotFix
		for _, hf := range data.Hotfixes {
			kb := strings.ToUpper(strings.TrimSpace(hf.HotFixID))
			if kb == "" {
				continue
			}
			kbSeen[kb] = true
			ver := fallbackIfEmpty(strings.TrimSpace(hf.InstalledOn), "installed")
			src := fallbackIfEmpty(strings.TrimSpace(hf.Description), "win32_qfe")
			all = append(all, protocol.PackageItem{
				Ecosystem:    "windows_update",
				Name:         truncate(kb, 255),
				Version:      truncate(ver, 128),
				Architecture: "amd64",
				Source:       truncate(src, 128),
			})
		}
		// 2. Installed KBs extracted from CBS registry packages
		for _, pkgName := range data.CBSPackages {
			matches := kbRegex.FindAllStringSubmatch(pkgName, -1)
			for _, m := range matches {
				kb := strings.ToUpper(m[1])
				if kbSeen[kb] {
					continue
				}
				kbSeen[kb] = true
				all = append(all, protocol.PackageItem{
					Ecosystem:    "windows_update",
					Name:         kb,
					Version:      "installed",
					Architecture: "amd64",
					Source:       "windows_cbs",
				})
			}
		}
		// 3. Optional missing updates via WUA read-only IUpdateSearcher
		if includeWUA {
			if data.WUAError != "" {
				warnings = append(warnings, "wua:"+data.WUAError)
			}
			for _, u := range data.WUAMissing {
				name := strings.TrimSpace(u.Title)
				if len(u.KBArticleIDs) > 0 && strings.TrimSpace(u.KBArticleIDs[0]) != "" {
					kb := strings.ToUpper(strings.TrimSpace(u.KBArticleIDs[0]))
					if !strings.HasPrefix(kb, "KB") {
						kb = "KB" + kb
					}
					name = kb + " - " + name
				}
				if name == "" {
					continue
				}
				ver := "missing"
				if sev := strings.TrimSpace(u.MsrcSeverity); sev != "" {
					ver = "missing:" + strings.ToLower(sev)
				}
				all = append(all, protocol.PackageItem{
					Ecosystem:    "windows_update",
					Name:         truncate(name, 255),
					Version:      truncate(ver, 128),
					Architecture: "amd64",
					Source:       "wua_missing",
				})
			}
		}
	}

	all = deduplicateAndSortPackages(all)
	if len(all) > maxReportedPackages {
		all = all[:maxReportedPackages]
	}
	return all, warnings
}

func collectWindowsListeningPorts(data *WindowsHostData) ([]protocol.ListeningPortItem, error) {
	if data == nil {
		return nil, fmt.Errorf("windows socket data unavailable")
	}
	seen := make(map[string]protocol.ListeningPortItem)
	for _, s := range data.Sockets {
		proto := strings.ToLower(strings.TrimSpace(s.Protocol))
		switch proto {
		case "tcp", "tcp6", "udp", "udp6":
		default:
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(s.BindAddress))
		loopback := false
		addrStr := strings.TrimSpace(s.BindAddress)
		if ip != nil {
			loopback = ip.IsLoopback()
			addrStr = ip.String()
		}
		if addrStr == "" || s.Port < 0 || s.Port > 65535 {
			continue
		}
		var pidPtr *int
		if s.PID >= 0 {
			p := s.PID
			pidPtr = &p
		}
		var procPtr *string
		if pn := strings.TrimSpace(s.ProcessName); pn != "" {
			procPtr = strPtr(truncate(pn, 128))
		}
		k := fmt.Sprintf("%s\x00%s\x00%d", proto, addrStr, s.Port)
		if _, exists := seen[k]; !exists {
			seen[k] = protocol.ListeningPortItem{
				Protocol:     proto,
				BindAddress:  truncate(addrStr, 45),
				Port:         s.Port,
				ProcessName:  procPtr,
				PID:          pidPtr,
				LoopbackOnly: loopback,
			}
		}
	}

	out := make([]protocol.ListeningPortItem, 0, len(seen))
	for _, item := range seen {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		if out[i].Protocol != out[j].Protocol {
			return out[i].Protocol < out[j].Protocol
		}
		return out[i].BindAddress < out[j].BindAddress
	})
	if len(out) > maxReportedPorts {
		out = out[:maxReportedPorts]
	}
	return out, nil
}

func collectWindowsServices(data *WindowsHostData) ([]protocol.ServiceItem, error) {
	if data == nil {
		return nil, fmt.Errorf("windows service data unavailable")
	}
	seen := make(map[string]protocol.ServiceItem)
	for _, svc := range data.Services {
		name := strings.TrimSpace(svc.Name)
		if name == "" {
			continue
		}
		seen[name] = protocol.ServiceItem{
			Name:        truncate(name, 160),
			DisplayName: strPtr(truncate(strings.TrimSpace(svc.DisplayName), 200)),
			Status:      normalizeWindowsServiceStatus(svc.Status),
			StartMode:   normalizeWindowsServiceStartMode(svc.StartMode),
			BinaryPath:  NormalizeWindowsBinaryPath(svc.BinaryPath),
		}
	}
	out := make([]protocol.ServiceItem, 0, len(seen))
	for _, s := range seen {
		out = append(out, s)
	}
	return capServices(out), nil
}

// NormalizeWindowsBinaryPath strips CLI arguments from Windows service ImagePath values
// (handling both quoted `"C:\Program Files\App\svc.exe" -k arg` and unquoted paths).
func NormalizeWindowsBinaryPath(raw string) *string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if strings.HasPrefix(s, `"`) {
		if end := strings.IndexByte(s[1:], '"'); end != -1 {
			return strPtr(truncate(strings.TrimSpace(s[1:1+end]), 256))
		}
	}
	// If unquoted and contains .exe, cut right after first .exe token.
	lower := strings.ToLower(s)
	if idx := strings.Index(lower, ".exe"); idx != -1 {
		end := idx + 4
		if end == len(s) || s[end] == ' ' || s[end] == '\t' {
			return strPtr(truncate(strings.TrimSpace(s[:end]), 256))
		}
	}
	if sp := strings.IndexAny(s, " \t"); sp != -1 {
		s = s[:sp]
	}
	return strPtr(truncate(s, 256))
}

func normalizeWindowsServiceStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "running":
		return "running"
	case "stopped":
		return "stopped"
	case "paused":
		return "paused"
	default:
		return "unknown"
	}
}

func normalizeWindowsServiceStartMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "auto", "automatic", "auto_start":
		return "auto"
	case "manual", "demand", "demand_start":
		return "manual"
	case "disabled":
		return "disabled"
	default:
		return "unknown"
	}
}

func collectWindowsConfigChecks(env Env, data *WindowsHostData, includeWUA bool) []protocol.ConfigCheckItem {
	now := time.Now().UTC()
	if env.Now != nil {
		now = env.Now().UTC()
	}
	ts := now.Format(time.RFC3339)
	if data == nil {
		return []protocol.ConfigCheckItem{
			{
				CheckID:         "KAVACH-WIN-DEF-001",
				Benchmark:       windowsBaselineBenchmark,
				Title:           "Windows Defender Antivirus and real-time protection enabled",
				Status:          "error",
				ObservedSummary: strPtr("Unable to read Windows host security posture"),
				CheckedAt:       &ts,
			},
		}
	}

	checks := []protocol.ConfigCheckItem{
		checkWindowsDefender(data.Posture.Defender, ts),
		checkWindowsFirewall(data.Posture.Firewall, ts),
		checkWindowsBitLocker(data.Posture.BitLocker, ts),
		checkWindowsSMBv1(data.Posture.SMBv1, ts),
		checkWindowsPasswordPolicy(data.Posture.PasswordPolicy, ts),
		checkWindowsUAC(data.Posture.UAC, ts),
		checkWindowsWUA(data.WUAMissing, data.WUAError, includeWUA, ts),
	}
	return checks
}

func checkWindowsDefender(d WindowsDefenderState, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-WIN-DEF-001",
		Benchmark: windowsBaselineBenchmark,
		Title:     "Windows Defender Antivirus & Real-Time Protection enabled",
		Expected:  strPtr("AntivirusEnabled=true and RealTimeProtectionEnabled=true"),
		CheckedAt: &ts,
	}
	if d.DisableAntiSpyware != nil && *d.DisableAntiSpyware == 1 {
		item.Status = "fail"
		item.ObservedSummary = strPtr("Policy DisableAntiSpyware=1 disables Windows Defender")
		return item
	}
	if d.DisableRealtimeMonitoring != nil && *d.DisableRealtimeMonitoring == 1 {
		item.Status = "fail"
		item.ObservedSummary = strPtr("DisableRealtimeMonitoring=1 disables real-time protection")
		return item
	}
	if d.RealTimeProtectionEnabled != nil && !*d.RealTimeProtectionEnabled {
		item.Status = "fail"
		item.ObservedSummary = strPtr("RealTimeProtectionEnabled=false reported by Windows Defender")
		return item
	}
	if d.AntivirusEnabled != nil && *d.AntivirusEnabled && (d.RealTimeProtectionEnabled == nil || *d.RealTimeProtectionEnabled) {
		item.Status = "pass"
		item.ObservedSummary = strPtr("Windows Defender AV and real-time protection active")
		return item
	}
	if d.ServiceRunning != nil && *d.ServiceRunning {
		item.Status = "pass"
		item.ObservedSummary = strPtr("WinDefend service running with real-time protection not disabled")
		return item
	}
	if d.ServiceRunning != nil && !*d.ServiceRunning {
		item.Status = "fail"
		item.ObservedSummary = strPtr("WinDefend service is not running")
		return item
	}
	item.Status = "warn"
	item.ObservedSummary = strPtr("Defender state incomplete (verify WinDefend or third-party EDR)")
	return item
}

func checkWindowsFirewall(fw WindowsFirewallState, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-WIN-FW-001",
		Benchmark: windowsBaselineBenchmark,
		Title:     "Windows Defender Firewall enabled on Domain, Private, and Public profiles",
		Expected:  strPtr("Domain=1, Private=1, Public=1"),
		CheckedAt: &ts,
	}
	if fw.DomainEnabled == nil && fw.PrivateEnabled == nil && fw.PublicEnabled == nil {
		item.Status = "error"
		item.ObservedSummary = strPtr("Firewall profile registry keys unreadable")
		return item
	}
	disabled := make([]string, 0, 3)
	checkProf := func(name string, v *int) {
		if v == nil || *v != 1 {
			disabled = append(disabled, name)
		}
	}
	checkProf("Domain", fw.DomainEnabled)
	checkProf("Private", fw.PrivateEnabled)
	checkProf("Public", fw.PublicEnabled)

	if len(disabled) == 0 {
		item.Status = "pass"
		item.ObservedSummary = strPtr("Domain=1, Private=1, Public=1")
		return item
	}
	item.Status = "fail"
	item.ObservedSummary = strPtr(truncate("Firewall disabled/unset for profile(s): "+strings.Join(disabled, ", "), 160))
	return item
}

func checkWindowsBitLocker(bl WindowsBitLockerInfo, ts string) protocol.ConfigCheckItem {
	vol := fallbackIfEmpty(strings.TrimSpace(bl.Volume), "C:")
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-WIN-ENC-001",
		Benchmark: windowsBaselineBenchmark,
		Title:     "BitLocker Drive Encryption active on OS volume",
		Expected:  strPtr("BitLocker ProtectionStatus=On on " + vol),
		CheckedAt: &ts,
	}
	switch strings.ToLower(strings.TrimSpace(bl.ProtectionStatus)) {
	case "on":
		item.Status = "pass"
		summary := fmt.Sprintf("BitLocker Protection On on %s", vol)
		if bl.EncryptionMethod != "" {
			summary += " (" + bl.EncryptionMethod + ")"
		}
		item.ObservedSummary = strPtr(truncate(summary, 160))
	case "suspended":
		item.Status = "warn"
		item.ObservedSummary = strPtr(truncate("BitLocker protection is currently suspended on "+vol, 160))
	case "off":
		item.Status = "fail"
		item.ObservedSummary = strPtr(truncate("BitLocker protection is Off on "+vol, 160))
	case "not_applicable":
		item.Status = "not_applicable"
		item.ObservedSummary = strPtr("BitLocker management feature not installed")
	default:
		item.Status = "warn"
		item.ObservedSummary = strPtr("BitLocker protection status unavailable (requires elevated read)")
	}
	return item
}

func checkWindowsSMBv1(smb WindowsSMBv1State, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-WIN-SMB-001",
		Benchmark: windowsBaselineBenchmark,
		Title:     "Legacy SMBv1 protocol disabled",
		Expected:  strPtr("LanmanServer SMB1=0 and mrxsmb10 disabled"),
		CheckedAt: &ts,
	}
	if smb.FeatureEnabled != nil && *smb.FeatureEnabled {
		item.Status = "fail"
		item.ObservedSummary = strPtr("Windows optional feature SMB1Protocol is enabled")
		return item
	}
	if smb.LanmanServerSMB1 != nil && *smb.LanmanServerSMB1 != 0 {
		item.Status = "fail"
		item.ObservedSummary = strPtr("LanmanServer\\Parameters\\SMB1 is enabled (non-zero)")
		return item
	}
	if smb.Mrxsmb10Start != nil && *smb.Mrxsmb10Start != 4 {
		item.Status = "fail"
		item.ObservedSummary = strPtr(fmt.Sprintf("mrxsmb10 driver Start=%d (expected 4=Disabled)", *smb.Mrxsmb10Start))
		return item
	}
	item.Status = "pass"
	item.ObservedSummary = strPtr("SMBv1 server & client driver disabled")
	return item
}

func checkWindowsPasswordPolicy(pp WindowsPasswordState, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-WIN-PWD-001",
		Benchmark: windowsBaselineBenchmark,
		Title:     "Local password length (>=12) and account lockout policy enforced",
		Expected:  strPtr("MinPasswordLength>=12 and LockoutThreshold 1..10"),
		CheckedAt: &ts,
	}
	if !pp.Loaded {
		item.Status = "error"
		item.ObservedSummary = strPtr("Local password/lockout policy unreadable")
		return item
	}
	issues := make([]string, 0, 3)
	if pp.MinPasswordLength < 12 {
		issues = append(issues, fmt.Sprintf("MinPasswordLength=%d (<12)", pp.MinPasswordLength))
	}
	if pp.LockoutThreshold == 0 || pp.LockoutThreshold > 10 {
		issues = append(issues, fmt.Sprintf("LockoutThreshold=%d (expected 1..10)", pp.LockoutThreshold))
	}
	if pp.ComplexityEnabled != nil && !*pp.ComplexityEnabled {
		issues = append(issues, "PasswordComplexity=disabled")
	}
	if len(issues) == 0 {
		item.Status = "pass"
		item.ObservedSummary = strPtr(truncate(fmt.Sprintf("MinLen=%d, Lockout=%d, MaxAge=%dd", pp.MinPasswordLength, pp.LockoutThreshold, pp.MaxPasswordAgeDays), 160))
		return item
	}
	item.Status = "fail"
	item.ObservedSummary = strPtr(truncate(strings.Join(issues, "; "), 160))
	return item
}

func checkWindowsUAC(uac WindowsUACState, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-WIN-UAC-001",
		Benchmark: windowsBaselineBenchmark,
		Title:     "User Account Control (UAC) enabled (EnableLUA=1)",
		Expected:  strPtr("EnableLUA=1 and ConsentPromptBehaviorAdmin!=0"),
		CheckedAt: &ts,
	}
	if uac.EnableLUA == nil {
		item.Status = "error"
		item.ObservedSummary = strPtr("UAC policy registry key EnableLUA unreadable")
		return item
	}
	if *uac.EnableLUA != 1 {
		item.Status = "fail"
		item.ObservedSummary = strPtr(fmt.Sprintf("EnableLUA=%d (UAC disabled)", *uac.EnableLUA))
		return item
	}
	if uac.ConsentPromptBehaviorAdmin != nil && *uac.ConsentPromptBehaviorAdmin == 0 {
		item.Status = "warn"
		item.ObservedSummary = strPtr("EnableLUA=1 but ConsentPromptBehaviorAdmin=0 (elevate without prompting)")
		return item
	}
	item.Status = "pass"
	item.ObservedSummary = strPtr("EnableLUA=1 with elevation prompt enforced")
	return item
}

func checkWindowsWUA(missing []WindowsWUAUpdate, wuaErr string, includeWUA bool, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-WIN-WUA-001",
		Benchmark: windowsBaselineBenchmark,
		Title:     "Windows Update Agent (WUA) missing software/security updates",
		Expected:  strPtr("Zero missing software updates via read-only WUA check"),
		CheckedAt: &ts,
	}
	if !includeWUA {
		item.Status = "not_applicable"
		item.ObservedSummary = strPtr("WUA missing-update query disabled (enable_wua=false)")
		return item
	}
	if wuaErr != "" {
		item.Status = "error"
		item.ObservedSummary = strPtr(truncate("WUA query error: "+wuaErr, 160))
		return item
	}
	if len(missing) == 0 {
		item.Status = "pass"
		item.ObservedSummary = strPtr("0 missing updates reported by WUA")
		return item
	}
	item.Status = "fail"
	item.ObservedSummary = strPtr(fmt.Sprintf("%d missing software update(s) reported by WUA", len(missing)))
	return item
}

// ParseWindowsAppxJSON parses JSON output from `Get-AppxPackage` (supports both single object and array).
func ParseWindowsAppxJSON(raw []byte) []WindowsAppxRecord {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		var list []WindowsAppxRecord
		if err := json.Unmarshal(trimmed, &list); err == nil {
			return list
		}
		return nil
	}
	var single WindowsAppxRecord
	if err := json.Unmarshal(trimmed, &single); err == nil && single.Name != "" {
		return []WindowsAppxRecord{single}
	}
	return nil
}

// ParseWindowsHotfixJSON parses JSON output from `Get-HotFix` (single object or array).
func ParseWindowsHotfixJSON(raw []byte) []WindowsHotfixRecord {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		var list []WindowsHotfixRecord
		if err := json.Unmarshal(trimmed, &list); err == nil {
			return list
		}
		return nil
	}
	var single WindowsHotfixRecord
	if err := json.Unmarshal(trimmed, &single); err == nil && single.HotFixID != "" {
		return []WindowsHotfixRecord{single}
	}
	return nil
}

// ParseWindowsWUAJSON parses JSON output from read-only WUA UpdateSearcher query.
func ParseWindowsWUAJSON(raw []byte) []WindowsWUAUpdate {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '[' {
		var list []WindowsWUAUpdate
		if err := json.Unmarshal(trimmed, &list); err == nil {
			return list
		}
		return nil
	}
	var single WindowsWUAUpdate
	if err := json.Unmarshal(trimmed, &single); err == nil && single.Title != "" {
		return []WindowsWUAUpdate{single}
	}
	return nil
}

// ParseManageBdeStatus parses `manage-bde -status C:` text output into WindowsBitLockerInfo.
func ParseManageBdeStatus(raw []byte) WindowsBitLockerInfo {
	info := WindowsBitLockerInfo{Volume: "C:", ProtectionStatus: "unknown"}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "protection status:"):
			val := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(lower, "protection status:")))
			if strings.Contains(val, "protection on") {
				info.ProtectionStatus = "on"
			} else if strings.Contains(val, "protection off") {
				info.ProtectionStatus = "off"
			} else if strings.Contains(val, "suspended") {
				info.ProtectionStatus = "suspended"
			}
		case strings.HasPrefix(lower, "encryption method:"):
			info.EncryptionMethod = strings.TrimSpace(line[len("encryption method:"):])
		}
	}
	return info
}

func normalizeWindowsAppxArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "x64", "amd64":
		return "amd64"
	case "arm64":
		return "arm64"
	case "x86":
		return "x86"
	case "neutral":
		return "neutral"
	default:
		if raw == "" {
			return "neutral"
		}
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func slugifyPURL(s string) string {
	low := strings.ToLower(strings.TrimSpace(s))
	low = strings.ReplaceAll(low, " ", "-")
	low = nonSlugCharRegex.ReplaceAllString(low, "-")
	low = strings.Trim(low, "-.")
	if low == "" {
		return "package"
	}
	return low
}

func fallbackIfEmpty(s, fb string) string {
	if strings.TrimSpace(s) == "" {
		return fb
	}
	return s
}
