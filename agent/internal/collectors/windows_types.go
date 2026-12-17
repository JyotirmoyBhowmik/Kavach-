package collectors

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// WindowsHostData aggregates read-only Windows Registry, Win32 SCM, IP Helper,
// WMI/QFE, BitLocker, and optional WUA data. Live Windows builds populate this via Win32 APIs;
// unit tests populate it from recorded multi-version Windows fixtures.
type WindowsHostData struct {
	CurrentVersion WindowsCurrentVersion   `json:"current_version"`
	Identity       WindowsIdentityData     `json:"identity"`
	Uninstall      []WindowsUninstallEntry `json:"uninstall"`
	MSIProducts    []WindowsMSIProduct     `json:"msi_products"`
	AppxPackages   []WindowsAppxRecord     `json:"appx_packages"`
	Hotfixes       []WindowsHotfixRecord   `json:"hotfixes"`
	CBSPackages    []string                `json:"cbs_packages"`
	Sockets        []WindowsSocketRecord   `json:"sockets"`
	Services       []WindowsServiceRecord  `json:"services"`
	Posture        WindowsPostureSnapshot  `json:"posture"`
	WUAMissing     []WindowsWUAUpdate      `json:"wua_missing"`
	WUAError       string                  `json:"wua_error,omitempty"`
}

// WindowsCurrentVersion maps HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion.
type WindowsCurrentVersion struct {
	ProductName               string `json:"product_name"`
	EditionID                 string `json:"edition_id"`
	DisplayVersion            string `json:"display_version"`
	ReleaseID                 string `json:"release_id"`
	CurrentBuildNumber        string `json:"current_build_number"`
	CurrentMajorVersionNumber int    `json:"current_major_version_number"`
	CurrentMinorVersionNumber int    `json:"current_minor_version_number"`
	UBR                       int    `json:"ubr"`
}

// WindowsIdentityData holds Cryptography\MachineGuid and SMBIOS/hostname metadata.
type WindowsIdentityData struct {
	Hostname       string `json:"hostname"`
	Domain         string `json:"domain"`
	MachineGuid    string `json:"machine_guid"`
	BIOSSystemUUID string `json:"bios_system_uuid"`
	BootID         string `json:"boot_id"`
}

// WindowsUninstallEntry represents a single Uninstall subkey under 64-bit or 32-bit HKLM/HKCU.
type WindowsUninstallEntry struct {
	RegistryView     string `json:"registry_view"` // "64bit" or "32bit"
	KeyName          string `json:"key_name"`
	DisplayName      string `json:"display_name"`
	DisplayVersion   string `json:"display_version"`
	Publisher        string `json:"publisher"`
	WindowsInstaller int    `json:"windows_installer"`
	SystemComponent  int    `json:"system_component"`
	ParentKeyName    string `json:"parent_key_name,omitempty"`
}

// WindowsMSIProduct represents HKLM\SOFTWARE\Classes\Installer\Products\<GUID>.
type WindowsMSIProduct struct {
	ProductCode   string `json:"product_code"`
	ProductName   string `json:"product_name"`
	VersionString string `json:"version_string"`
	Publisher     string `json:"publisher"`
	Architecture  string `json:"architecture,omitempty"`
}

// WindowsAppxRecord represents a Get-AppxPackage / AppxAllUserStore entry.
type WindowsAppxRecord struct {
	Name            string `json:"Name"`
	Version         string `json:"Version"`
	Architecture    string `json:"Architecture"`
	Publisher       string `json:"Publisher"`
	PackageFullName string `json:"PackageFullName"`
}

// WindowsHotfixRecord represents a Win32_QuickFixEngineering / Get-HotFix item.
type WindowsHotfixRecord struct {
	HotFixID    string `json:"HotFixID"`
	Description string `json:"Description"`
	InstalledOn string `json:"InstalledOn"`
}

// WindowsWUAUpdate represents a missing update returned by read-only IUpdateSearcher::Search.
type WindowsWUAUpdate struct {
	Title        string   `json:"Title"`
	KBArticleIDs []string `json:"KBArticleIDs"`
	MsrcSeverity string   `json:"MsrcSeverity"`
	UpdateID     string   `json:"UpdateID"`
}

// WindowsSocketRecord represents an active TCP listener or UDP socket bound to a PID.
type WindowsSocketRecord struct {
	Protocol    string `json:"protocol"`
	BindAddress string `json:"bind_address"`
	Port        int    `json:"port"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
}

// WindowsServiceRecord represents a Windows SCM service entry.
type WindowsServiceRecord struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Status      string `json:"status"`
	StartMode   string `json:"start_mode"`
	BinaryPath  string `json:"binary_path"`
}

// WindowsPostureSnapshot holds read-only Defender, Firewall, BitLocker, SMBv1, Password Policy, and UAC state.
type WindowsPostureSnapshot struct {
	Defender       WindowsDefenderState `json:"defender"`
	Firewall       WindowsFirewallState `json:"firewall"`
	BitLocker      WindowsBitLockerInfo `json:"bitlocker"`
	SMBv1          WindowsSMBv1State    `json:"smbv1"`
	PasswordPolicy WindowsPasswordState `json:"password_policy"`
	UAC            WindowsUACState      `json:"uac"`
}

type WindowsDefenderState struct {
	AntivirusEnabled          *bool `json:"antivirus_enabled,omitempty"`
	RealTimeProtectionEnabled *bool `json:"real_time_protection_enabled,omitempty"`
	DisableRealtimeMonitoring *int  `json:"disable_realtime_monitoring,omitempty"`
	DisableAntiSpyware        *int  `json:"disable_anti_spyware,omitempty"`
	ServiceRunning            *bool `json:"service_running,omitempty"`
}

type WindowsFirewallState struct {
	DomainEnabled  *int `json:"domain_enabled,omitempty"`
	PrivateEnabled *int `json:"private_enabled,omitempty"`
	PublicEnabled  *int `json:"public_enabled,omitempty"`
}

type WindowsBitLockerInfo struct {
	Volume           string `json:"volume"`
	ProtectionStatus string `json:"protection_status"` // "on", "off", "suspended", "not_applicable", "unknown"
	EncryptionMethod string `json:"encryption_method,omitempty"`
	UsedSpaceOnly    bool   `json:"used_space_only,omitempty"`
}

type WindowsSMBv1State struct {
	LanmanServerSMB1 *int  `json:"lanman_server_smb1,omitempty"`
	Mrxsmb10Start    *int  `json:"mrxsmb10_start,omitempty"`
	FeatureEnabled   *bool `json:"feature_enabled,omitempty"`
}

type WindowsPasswordState struct {
	Loaded             bool  `json:"loaded"`
	MinPasswordLength  int   `json:"min_password_length"`
	MaxPasswordAgeDays int   `json:"max_password_age_days"`
	PasswordHistoryLen int   `json:"password_history_length"`
	LockoutThreshold   int   `json:"lockout_threshold"`
	ComplexityEnabled  *bool `json:"complexity_enabled,omitempty"`
}

type WindowsUACState struct {
	EnableLUA                  *int `json:"enable_lua,omitempty"`
	ConsentPromptBehaviorAdmin *int `json:"consent_prompt_behavior_admin,omitempty"`
	PromptOnSecureDesktop      *int `json:"prompt_on_secure_desktop,omitempty"`
}

// LoadWindowsFixturesFromDir reads recorded Windows host fixture files from disk for unit tests.
func LoadWindowsFixturesFromDir(dir string) (*WindowsHostData, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "host_snapshot.json"))
	if err != nil {
		return nil, err
	}
	var data WindowsHostData
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, err
	}
	return &data, nil
}
