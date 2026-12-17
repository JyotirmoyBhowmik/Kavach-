//go:build windows

package collectors

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	regKeyRead        = syscall.KEY_READ
	regKeyWow64_64Key = 0x0100
	regKeyWow64_32Key = 0x0200

	afINET  = 2
	afINET6 = 23

	tcpTableOwnerPIDListener = 3
	udpTableOwnerPID         = 1

	processQueryLimitedInformation = 0x1000

	scManagerEnumerateService = 0x0004
	serviceQueryConfig        = 0x0001
	scEnumProcessInfo         = 0
	serviceWin32              = 0x00000030
	serviceStateAll           = 0x00000003

	serviceStopped = 1
	serviceRunning = 4
	servicePaused  = 7

	serviceAutoStart   = 2
	serviceDemandStart = 3
	serviceDisabled    = 4
)

var (
	modKernel32Win = syscall.NewLazyDLL("kernel32.dll")
	modIphlpapi    = syscall.NewLazyDLL("iphlpapi.dll")
	modAdvapi32Win = syscall.NewLazyDLL("advapi32.dll")
	modNetapi32    = syscall.NewLazyDLL("netapi32.dll")

	procGetTickCount64             = modKernel32Win.NewProc("GetTickCount64")
	procOpenProcess                = modKernel32Win.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = modKernel32Win.NewProc("QueryFullProcessImageNameW")

	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modIphlpapi.NewProc("GetExtendedUdpTable")

	procOpenSCManagerW       = modAdvapi32Win.NewProc("OpenSCManagerW")
	procCloseServiceHandle   = modAdvapi32Win.NewProc("CloseServiceHandle")
	procEnumServicesStatusEx = modAdvapi32Win.NewProc("EnumServicesStatusExW")
	procOpenServiceW         = modAdvapi32Win.NewProc("OpenServiceW")
	procQueryServiceConfigW  = modAdvapi32Win.NewProc("QueryServiceConfigW")

	procNetUserModalsGet = modNetapi32.NewProc("NetUserModalsGet")
	procNetApiBufferFree = modNetapi32.NewProc("NetApiBufferFree")
)

func loadLiveWindowsData(ctx context.Context, env Env, opts Options) *WindowsHostData {
	data := &WindowsHostData{}

	// 1. OS Release, Build, Update Build Revision (UBR) from Registry
	const cvPath = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	data.CurrentVersion = WindowsCurrentVersion{
		ProductName:               regReadString(syscall.HKEY_LOCAL_MACHINE, cvPath, regKeyWow64_64Key, "ProductName"),
		EditionID:                 regReadString(syscall.HKEY_LOCAL_MACHINE, cvPath, regKeyWow64_64Key, "EditionID"),
		DisplayVersion:            regReadString(syscall.HKEY_LOCAL_MACHINE, cvPath, regKeyWow64_64Key, "DisplayVersion"),
		ReleaseID:                 regReadString(syscall.HKEY_LOCAL_MACHINE, cvPath, regKeyWow64_64Key, "ReleaseId"),
		CurrentBuildNumber:        regReadString(syscall.HKEY_LOCAL_MACHINE, cvPath, regKeyWow64_64Key, "CurrentBuildNumber"),
		CurrentMajorVersionNumber: regReadDWORDOr(syscall.HKEY_LOCAL_MACHINE, cvPath, regKeyWow64_64Key, "CurrentMajorVersionNumber", 10),
		CurrentMinorVersionNumber: regReadDWORDOr(syscall.HKEY_LOCAL_MACHINE, cvPath, regKeyWow64_64Key, "CurrentMinorVersionNumber", 0),
		UBR:                       regReadDWORDOr(syscall.HKEY_LOCAL_MACHINE, cvPath, regKeyWow64_64Key, "UBR", 0),
	}

	// 2. Host Identity Signals
	hn, _ := os.Hostname()
	bootTick, _, _ := procGetTickCount64.Call()
	bootUnix := time.Now().UTC().Add(-time.Duration(bootTick) * time.Millisecond).Unix()
	data.Identity = WindowsIdentityData{
		Hostname:       hn,
		Domain:         regReadString(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, regKeyWow64_64Key, "Domain"),
		MachineGuid:    regReadString(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, regKeyWow64_64Key, "MachineGuid"),
		BIOSSystemUUID: readWindowsBIOSUUID(ctx, env),
		BootID:         fmt.Sprintf("winboot-%d", bootUnix),
	}

	// 3. Installed Software (64-bit & 32-bit Uninstall Registry + MSI Products + Appx)
	data.Uninstall = append(data.Uninstall, readUninstallKeys(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, regKeyWow64_64Key, "64bit")...)
	data.Uninstall = append(data.Uninstall, readUninstallKeys(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, regKeyWow64_32Key, "32bit")...)
	data.Uninstall = append(data.Uninstall, readUninstallKeys(syscall.HKEY_CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, regKeyWow64_64Key, "64bit")...)
	data.MSIProducts = readMSIProductKeys()
	data.AppxPackages = readWindowsAppxPackages(ctx, env)

	// 4. Installed Updates (CBS Registry + Get-HotFix QFE)
	data.CBSPackages = regEnumSubkeys(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`, regKeyWow64_64Key)
	data.Hotfixes = readWindowsHotfixes(ctx, env)

	// 5. Listening Ports & Process Names (pure Win32 iphlpapi)
	data.Sockets = readLiveWindowsSockets()

	// 6. Services (pure Win32 SCM)
	data.Services = readLiveWindowsServices()

	// 7. Security Posture Checks
	data.Posture = readLiveWindowsPosture(ctx, env, data.Services)

	// 8. Optional Missing Updates via read-only Windows Update Agent (WUA) COM searcher
	if opts.IncludeWUA {
		data.WUAMissing, data.WUAError = queryReadOnlyWUA(ctx, env)
	}

	return data
}

func regReadString(root syscall.Handle, subkey string, viewFlag uint32, valueName string) string {
	h, err := openRegKey(root, subkey, viewFlag)
	if err != nil {
		return ""
	}
	defer syscall.RegCloseKey(h)
	namePtr, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return ""
	}
	var typ uint32
	var size uint32
	if err := syscall.RegQueryValueEx(h, namePtr, nil, &typ, nil, &size); err != nil || size == 0 || size > 65536 {
		return ""
	}
	buf := make([]uint16, size/2+1)
	if err := syscall.RegQueryValueEx(h, namePtr, nil, &typ, (*byte)(unsafe.Pointer(&buf[0])), &size); err != nil {
		return ""
	}
	if typ != syscall.REG_SZ && typ != syscall.REG_EXPAND_SZ {
		return ""
	}
	return strings.TrimRight(syscall.UTF16ToString(buf), "\x00")
}

func regReadDWORD(root syscall.Handle, subkey string, viewFlag uint32, valueName string) (int, bool) {
	h, err := openRegKey(root, subkey, viewFlag)
	if err != nil {
		return 0, false
	}
	defer syscall.RegCloseKey(h)
	namePtr, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return 0, false
	}
	var typ uint32
	var val uint32
	size := uint32(unsafe.Sizeof(val))
	if err := syscall.RegQueryValueEx(h, namePtr, nil, &typ, (*byte)(unsafe.Pointer(&val)), &size); err != nil {
		return 0, false
	}
	if typ != syscall.REG_DWORD {
		return 0, false
	}
	return int(val), true
}

func regReadDWORDPtr(root syscall.Handle, subkey string, viewFlag uint32, valueName string) *int {
	v, ok := regReadDWORD(root, subkey, viewFlag, valueName)
	if !ok {
		return nil
	}
	return &v
}

func regReadDWORDOr(root syscall.Handle, subkey string, viewFlag uint32, valueName string, def int) int {
	if v, ok := regReadDWORD(root, subkey, viewFlag, valueName); ok {
		return v
	}
	return def
}

func openRegKey(root syscall.Handle, subkey string, viewFlag uint32) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(subkey)
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	if err := syscall.RegOpenKeyEx(root, p, 0, regKeyRead|viewFlag, &h); err != nil {
		return 0, err
	}
	return h, nil
}

func regEnumSubkeys(root syscall.Handle, subkey string, viewFlag uint32) []string {
	h, err := openRegKey(root, subkey, viewFlag)
	if err != nil {
		return nil
	}
	defer syscall.RegCloseKey(h)
	var out []string
	var buf [512]uint16
	for i := uint32(0); ; i++ {
		n := uint32(len(buf))
		if err := syscall.RegEnumKeyEx(h, i, &buf[0], &n, nil, nil, nil, nil); err != nil {
			break
		}
		out = append(out, syscall.UTF16ToString(buf[:n]))
	}
	return out
}

func readUninstallKeys(root syscall.Handle, basePath string, viewFlag uint32, viewLabel string) []WindowsUninstallEntry {
	subkeys := regEnumSubkeys(root, basePath, viewFlag)
	out := make([]WindowsUninstallEntry, 0, len(subkeys))
	for _, k := range subkeys {
		full := basePath + `\` + k
		disp := regReadString(root, full, viewFlag, "DisplayName")
		if strings.TrimSpace(disp) == "" {
			continue
		}
		out = append(out, WindowsUninstallEntry{
			RegistryView:     viewLabel,
			KeyName:          k,
			DisplayName:      disp,
			DisplayVersion:   regReadString(root, full, viewFlag, "DisplayVersion"),
			Publisher:        regReadString(root, full, viewFlag, "Publisher"),
			WindowsInstaller: regReadDWORDOr(root, full, viewFlag, "WindowsInstaller", 0),
			SystemComponent:  regReadDWORDOr(root, full, viewFlag, "SystemComponent", 0),
			ParentKeyName:    regReadString(root, full, viewFlag, "ParentKeyName"),
		})
	}
	return out
}

func readMSIProductKeys() []WindowsMSIProduct {
	const base = `SOFTWARE\Classes\Installer\Products`
	subkeys := regEnumSubkeys(syscall.HKEY_LOCAL_MACHINE, base, regKeyWow64_64Key)
	out := make([]WindowsMSIProduct, 0, len(subkeys))
	for _, k := range subkeys {
		full := base + `\` + k
		name := regReadString(syscall.HKEY_LOCAL_MACHINE, full, regKeyWow64_64Key, "ProductName")
		if strings.TrimSpace(name) == "" {
			continue
		}
		ver := regReadString(syscall.HKEY_LOCAL_MACHINE, full, regKeyWow64_64Key, "Version")
		if ver == "" {
			if dv, ok := regReadDWORD(syscall.HKEY_LOCAL_MACHINE, full, regKeyWow64_64Key, "Version"); ok && dv > 0 {
				ver = fmt.Sprintf("%d.%d.%d", (dv>>24)&0xff, (dv>>16)&0xff, dv&0xffff)
			}
		}
		out = append(out, WindowsMSIProduct{
			ProductCode:   k,
			ProductName:   name,
			VersionString: ver,
			Publisher:     regReadString(syscall.HKEY_LOCAL_MACHINE, full, regKeyWow64_64Key, "Publisher"),
		})
	}
	return out
}

func runReadOnlyPowerShell(ctx context.Context, env Env, script string) ([]byte, error) {
	if env.LookPath == nil || env.RunReadCmd == nil {
		return nil, fmt.Errorf("command runner disabled")
	}
	psBin, err := env.LookPath("powershell.exe")
	if err != nil {
		psBin, err = env.LookPath("pwsh.exe")
		if err != nil {
			return nil, err
		}
	}
	return env.RunReadCmd(ctx, psBin, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
}

func readWindowsBIOSUUID(ctx context.Context, env Env) string {
	out, err := runReadOnlyPowerShell(ctx, env, "(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID")
	if err == nil {
		u := strings.TrimSpace(string(out))
		if u != "" && !strings.EqualFold(u, "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF") {
			return u
		}
	}
	return ""
}

func readWindowsAppxPackages(ctx context.Context, env Env) []WindowsAppxRecord {
	const script = "Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Select-Object Name,Version,Architecture,Publisher,PackageFullName | ConvertTo-Json -Compress"
	if out, err := runReadOnlyPowerShell(ctx, env, script); err == nil {
		if list := ParseWindowsAppxJSON(out); len(list) > 0 {
			return list
		}
	}
	const userScript = "Get-AppxPackage -ErrorAction SilentlyContinue | Select-Object Name,Version,Architecture,Publisher,PackageFullName | ConvertTo-Json -Compress"
	if out, err := runReadOnlyPowerShell(ctx, env, userScript); err == nil {
		return ParseWindowsAppxJSON(out)
	}
	return nil
}

func readWindowsHotfixes(ctx context.Context, env Env) []WindowsHotfixRecord {
	const script = "Get-HotFix -ErrorAction SilentlyContinue | Select-Object HotFixID,Description,@{Name='InstalledOn';Expression={if($_.InstalledOn){$_.InstalledOn.ToString('yyyy-MM-dd')}else{''}}} | ConvertTo-Json -Compress"
	if out, err := runReadOnlyPowerShell(ctx, env, script); err == nil {
		return ParseWindowsHotfixJSON(out)
	}
	return nil
}

func queryReadOnlyWUA(ctx context.Context, env Env) ([]WindowsWUAUpdate, string) {
	const script = "$s=New-Object -ComObject Microsoft.Update.Session; $r=$s.CreateUpdateSearcher().Search(\"IsInstalled=0 and Type='Software' and IsHidden=0\"); $r.Updates | ForEach-Object { [PSCustomObject]@{ Title=$_.Title; KBArticleIDs=@($_.KBArticleIDs); MsrcSeverity=[string]$_.MsrcSeverity; UpdateID=$_.Identity.UpdateID } } | ConvertTo-Json -Compress"
	out, err := runReadOnlyPowerShell(ctx, env, script)
	if err != nil {
		return nil, err.Error()
	}
	return ParseWindowsWUAJSON(out), ""
}

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeId  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeId uint32
	RemotePort    uint32
	State         uint32
	OwningPid     uint32
}

type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPid uint32
}

type mibUDP6RowOwnerPID struct {
	LocalAddr    [16]byte
	LocalScopeId uint32
	LocalPort    uint32
	OwningPid    uint32
}

func readLiveWindowsSockets() []WindowsSocketRecord {
	var out []WindowsSocketRecord
	procNames := make(map[int]string)
	lookupProc := func(pid int) string {
		if n, ok := procNames[pid]; ok {
			return n
		}
		n := resolveWindowsProcessName(pid)
		procNames[pid] = n
		return n
	}

	// TCP IPv4 LISTEN
	if buf := fetchExtendedTable(procGetExtendedTcpTable, afINET, tcpTableOwnerPIDListener); len(buf) >= 4 {
		count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
		rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
		for i := 0; i < count && 4+uintptr(i+1)*rowSize <= uintptr(len(buf)); i++ {
			row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4+uintptr(i)*rowSize]))
			var ipBytes [4]byte
			binary.LittleEndian.PutUint32(ipBytes[:], row.LocalAddr)
			port := decodeWinPort(row.LocalPort)
			pid := int(row.OwningPid)
			out = append(out, WindowsSocketRecord{
				Protocol:    "tcp",
				BindAddress: net.IPv4(ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3]).String(),
				Port:        port,
				PID:         pid,
				ProcessName: lookupProc(pid),
			})
		}
	}

	// TCP IPv6 LISTEN
	if buf := fetchExtendedTable(procGetExtendedTcpTable, afINET6, tcpTableOwnerPIDListener); len(buf) >= 4 {
		count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
		rowSize := unsafe.Sizeof(mibTCP6RowOwnerPID{})
		for i := 0; i < count && 4+uintptr(i+1)*rowSize <= uintptr(len(buf)); i++ {
			row := (*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4+uintptr(i)*rowSize]))
			port := decodeWinPort(row.LocalPort)
			pid := int(row.OwningPid)
			out = append(out, WindowsSocketRecord{
				Protocol:    "tcp6",
				BindAddress: net.IP(row.LocalAddr[:]).String(),
				Port:        port,
				PID:         pid,
				ProcessName: lookupProc(pid),
			})
		}
	}

	// UDP IPv4
	if buf := fetchExtendedTable(procGetExtendedUdpTable, afINET, udpTableOwnerPID); len(buf) >= 4 {
		count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
		rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
		for i := 0; i < count && 4+uintptr(i+1)*rowSize <= uintptr(len(buf)); i++ {
			row := (*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[4+uintptr(i)*rowSize]))
			var ipBytes [4]byte
			binary.LittleEndian.PutUint32(ipBytes[:], row.LocalAddr)
			port := decodeWinPort(row.LocalPort)
			if port == 0 {
				continue
			}
			pid := int(row.OwningPid)
			out = append(out, WindowsSocketRecord{
				Protocol:    "udp",
				BindAddress: net.IPv4(ipBytes[0], ipBytes[1], ipBytes[2], ipBytes[3]).String(),
				Port:        port,
				PID:         pid,
				ProcessName: lookupProc(pid),
			})
		}
	}

	// UDP IPv6
	if buf := fetchExtendedTable(procGetExtendedUdpTable, afINET6, udpTableOwnerPID); len(buf) >= 4 {
		count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
		rowSize := unsafe.Sizeof(mibUDP6RowOwnerPID{})
		for i := 0; i < count && 4+uintptr(i+1)*rowSize <= uintptr(len(buf)); i++ {
			row := (*mibUDP6RowOwnerPID)(unsafe.Pointer(&buf[4+uintptr(i)*rowSize]))
			port := decodeWinPort(row.LocalPort)
			if port == 0 {
				continue
			}
			pid := int(row.OwningPid)
			out = append(out, WindowsSocketRecord{
				Protocol:    "udp6",
				BindAddress: net.IP(row.LocalAddr[:]).String(),
				Port:        port,
				PID:         pid,
				ProcessName: lookupProc(pid),
			})
		}
	}
	return out
}

func fetchExtendedTable(proc *syscall.LazyProc, af, tableClass uint32) []byte {
	var size uint32
	ret, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 1, uintptr(af), uintptr(tableClass), 0)
	if ret != 122 && size == 0 { // 122 == ERROR_INSUFFICIENT_BUFFER
		return nil
	}
	buf := make([]byte, size+1024)
	sz := uint32(len(buf))
	ret, _, _ = proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)), 1, uintptr(af), uintptr(tableClass), 0)
	if ret != 0 {
		return nil
	}
	return buf[:sz]
}

func decodeWinPort(raw uint32) int {
	return int((raw&0xff)<<8 | ((raw >> 8) & 0xff))
}

func resolveWindowsProcessName(pid int) string {
	if pid == 0 {
		return "System Idle Process"
	}
	if pid == 4 {
		return "System"
	}
	h, _, _ := procOpenProcess.Call(uintptr(processQueryLimitedInformation), 0, uintptr(uint32(pid)))
	if h == 0 {
		return ""
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	var buf [512]uint16
	sz := uint32(len(buf))
	r1, _, _ := procQueryFullProcessImageNameW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&sz)))
	if r1 == 0 || sz == 0 {
		return ""
	}
	return filepath.Base(syscall.UTF16ToString(buf[:sz]))
}

type serviceStatusProcess struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
	ProcessID               uint32
	ServiceFlags            uint32
}

type enumServiceStatusProcess struct {
	ServiceName          *uint16
	DisplayName          *uint16
	ServiceStatusProcess serviceStatusProcess
}

type queryServiceConfig struct {
	ServiceType      uint32
	StartType        uint32
	ErrorControl     uint32
	BinaryPathName   *uint16
	LoadOrderGroup   *uint16
	TagID            uint32
	Dependencies     *uint16
	ServiceStartName *uint16
	DisplayName      *uint16
}

func readLiveWindowsServices() []WindowsServiceRecord {
	scm, _, _ := procOpenSCManagerW.Call(0, 0, uintptr(scManagerEnumerateService))
	if scm == 0 {
		return nil
	}
	defer procCloseServiceHandle.Call(scm)

	var needed, returned, resume uint32
	_, _, _ = procEnumServicesStatusEx.Call(
		scm,
		uintptr(scEnumProcessInfo),
		uintptr(serviceWin32),
		uintptr(serviceStateAll),
		0,
		0,
		uintptr(unsafe.Pointer(&needed)),
		uintptr(unsafe.Pointer(&returned)),
		uintptr(unsafe.Pointer(&resume)),
		0,
	)
	if needed == 0 {
		return nil
	}
	buf := make([]byte, needed+4096)
	r1, _, _ := procEnumServicesStatusEx.Call(
		scm,
		uintptr(scEnumProcessInfo),
		uintptr(serviceWin32),
		uintptr(serviceStateAll),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&needed)),
		uintptr(unsafe.Pointer(&returned)),
		uintptr(unsafe.Pointer(&resume)),
		0,
	)
	if r1 == 0 {
		return nil
	}

	elemSize := unsafe.Sizeof(enumServiceStatusProcess{})
	out := make([]WindowsServiceRecord, 0, returned)
	for i := uint32(0); i < returned; i++ {
		item := (*enumServiceStatusProcess)(unsafe.Pointer(&buf[uintptr(i)*elemSize]))
		name := utf16PtrToString(item.ServiceName)
		disp := utf16PtrToString(item.DisplayName)
		status := "unknown"
		switch item.ServiceStatusProcess.CurrentState {
		case serviceRunning:
			status = "running"
		case serviceStopped:
			status = "stopped"
		case servicePaused:
			status = "paused"
		}
		startMode, binPath := queryServiceStartAndPath(scm, item.ServiceName)
		out = append(out, WindowsServiceRecord{
			Name:        name,
			DisplayName: disp,
			Status:      status,
			StartMode:   startMode,
			BinaryPath:  binPath,
		})
	}
	return out
}

func queryServiceStartAndPath(scm uintptr, serviceNamePtr *uint16) (string, string) {
	if serviceNamePtr == nil {
		return "unknown", ""
	}
	svcHandle, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(serviceNamePtr)), uintptr(serviceQueryConfig))
	if svcHandle == 0 {
		return "unknown", ""
	}
	defer procCloseServiceHandle.Call(svcHandle)

	var needed uint32
	_, _, _ = procQueryServiceConfigW.Call(svcHandle, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 || needed > 65536 {
		return "unknown", ""
	}
	buf := make([]byte, needed)
	r1, _, _ := procQueryServiceConfigW.Call(svcHandle, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&needed)))
	if r1 == 0 {
		return "unknown", ""
	}
	cfg := (*queryServiceConfig)(unsafe.Pointer(&buf[0]))
	startMode := "unknown"
	switch cfg.StartType {
	case serviceAutoStart:
		startMode = "auto"
	case serviceDemandStart:
		startMode = "manual"
	case serviceDisabled:
		startMode = "disabled"
	}
	return startMode, utf16PtrToString(cfg.BinaryPathName)
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	s := make([]uint16, 0, 64)
	for ptr := unsafe.Pointer(p); ; ptr = unsafe.Add(ptr, 2) {
		ch := *(*uint16)(ptr)
		if ch == 0 {
			break
		}
		s = append(s, ch)
		if len(s) > 4096 {
			break
		}
	}
	return syscall.UTF16ToString(s)
}

func readLiveWindowsPosture(ctx context.Context, env Env, services []WindowsServiceRecord) WindowsPostureSnapshot {
	snap := WindowsPostureSnapshot{}

	// Defender
	winDefendRunning := false
	for _, s := range services {
		if strings.EqualFold(s.Name, "WinDefend") && s.Status == "running" {
			winDefendRunning = true
			break
		}
	}
	snap.Defender = WindowsDefenderState{
		ServiceRunning:            &winDefendRunning,
		DisableRealtimeMonitoring: regReadDWORDPtr(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`, regKeyWow64_64Key, "DisableRealtimeMonitoring"),
		DisableAntiSpyware:        regReadDWORDPtr(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows Defender`, regKeyWow64_64Key, "DisableAntiSpyware"),
	}
	if out, err := runReadOnlyPowerShell(ctx, env, "$m=Get-MpComputerStatus -ErrorAction SilentlyContinue; if($m){ \"$($m.AntivirusEnabled)|$($m.RealTimeProtectionEnabled)\" }"); err == nil {
		parts := strings.Split(strings.TrimSpace(string(out)), "|")
		if len(parts) == 2 {
			av := strings.EqualFold(strings.TrimSpace(parts[0]), "True")
			rt := strings.EqualFold(strings.TrimSpace(parts[1]), "True")
			snap.Defender.AntivirusEnabled = &av
			snap.Defender.RealTimeProtectionEnabled = &rt
		}
	}

	// Firewall profiles
	const fwBase = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`
	snap.Firewall = WindowsFirewallState{
		DomainEnabled:  regReadDWORDPtr(syscall.HKEY_LOCAL_MACHINE, fwBase+`\DomainProfile`, regKeyWow64_64Key, "EnableFirewall"),
		PrivateEnabled: regReadDWORDPtr(syscall.HKEY_LOCAL_MACHINE, fwBase+`\StandardProfile`, regKeyWow64_64Key, "EnableFirewall"),
		PublicEnabled:  regReadDWORDPtr(syscall.HKEY_LOCAL_MACHINE, fwBase+`\PublicProfile`, regKeyWow64_64Key, "EnableFirewall"),
	}

	// SMBv1
	snap.SMBv1 = WindowsSMBv1State{
		LanmanServerSMB1: regReadDWORDPtr(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, regKeyWow64_64Key, "SMB1"),
		Mrxsmb10Start:    regReadDWORDPtr(syscall.HKEY_LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\mrxsmb10`, regKeyWow64_64Key, "Start"),
	}

	// UAC
	const uacPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	snap.UAC = WindowsUACState{
		EnableLUA:                  regReadDWORDPtr(syscall.HKEY_LOCAL_MACHINE, uacPath, regKeyWow64_64Key, "EnableLUA"),
		ConsentPromptBehaviorAdmin: regReadDWORDPtr(syscall.HKEY_LOCAL_MACHINE, uacPath, regKeyWow64_64Key, "ConsentPromptBehaviorAdmin"),
		PromptOnSecureDesktop:      regReadDWORDPtr(syscall.HKEY_LOCAL_MACHINE, uacPath, regKeyWow64_64Key, "PromptOnSecureDesktop"),
	}

	// BitLocker
	snap.BitLocker = readWindowsBitLocker(ctx, env)

	// Local Password & Lockout Policy via netapi32 NetUserModalsGet
	snap.PasswordPolicy = readWindowsPasswordPolicy()

	return snap
}

func readWindowsBitLocker(ctx context.Context, env Env) WindowsBitLockerInfo {
	if env.LookPath != nil && env.RunReadCmd != nil {
		if bin, err := env.LookPath("manage-bde.exe"); err == nil {
			sysDrive := fallbackIfEmpty(os.Getenv("SystemDrive"), "C:")
			if out, rerr := env.RunReadCmd(ctx, bin, "-status", sysDrive); rerr == nil || len(out) > 0 {
				info := ParseManageBdeStatus(out)
				info.Volume = sysDrive
				if info.ProtectionStatus != "unknown" {
					return info
				}
			}
		}
	}
	if out, err := runReadOnlyPowerShell(ctx, env, "$v=Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue; if($v){ \"$($v.ProtectionStatus)|$($v.EncryptionMethod)\" }"); err == nil {
		parts := strings.Split(strings.TrimSpace(string(out)), "|")
		if len(parts) >= 1 && strings.TrimSpace(parts[0]) != "" {
			st := strings.ToLower(strings.TrimSpace(parts[0]))
			if st == "1" {
				st = "on"
			} else if st == "0" {
				st = "off"
			}
			method := ""
			if len(parts) > 1 {
				method = strings.TrimSpace(parts[1])
			}
			return WindowsBitLockerInfo{
				Volume:           fallbackIfEmpty(os.Getenv("SystemDrive"), "C:"),
				ProtectionStatus: st,
				EncryptionMethod: method,
			}
		}
	}
	return WindowsBitLockerInfo{Volume: "C:", ProtectionStatus: "unknown"}
}

type userModalsInfo0 struct {
	MinPasswdLen    uint32
	MaxPasswdAge    uint32
	MinPasswdAge    uint32
	ForceLogoff     uint32
	PasswordHistLen uint32
}

type userModalsInfo3 struct {
	LockoutDuration          uint32
	LockoutObservationWindow uint32
	LockoutThreshold         uint32
}

func readWindowsPasswordPolicy() WindowsPasswordState {
	var st WindowsPasswordState
	var info0 *userModalsInfo0
	r0, _, _ := procNetUserModalsGet.Call(0, 0, uintptr(unsafe.Pointer(&info0)))
	if r0 == 0 && info0 != nil {
		st.Loaded = true
		st.MinPasswordLength = int(info0.MinPasswdLen)
		st.PasswordHistoryLen = int(info0.PasswordHistLen)
		if info0.MaxPasswdAge == 0xffffffff {
			st.MaxPasswordAgeDays = 0
		} else {
			st.MaxPasswordAgeDays = int(info0.MaxPasswdAge / 86400)
		}
		_, _, _ = procNetApiBufferFree.Call(uintptr(unsafe.Pointer(info0)))
	}
	var info3 *userModalsInfo3
	r3, _, _ := procNetUserModalsGet.Call(0, 3, uintptr(unsafe.Pointer(&info3)))
	if r3 == 0 && info3 != nil {
		st.Loaded = true
		st.LockoutThreshold = int(info3.LockoutThreshold)
		_, _, _ = procNetApiBufferFree.Call(uintptr(unsafe.Pointer(info3)))
	}
	return st
}
