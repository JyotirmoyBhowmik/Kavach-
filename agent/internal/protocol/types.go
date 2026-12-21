package protocol

const (
	SchemaVersion = "1.0"
)

// AgentVersion is injected at release build time via -ldflags; defaults to 1.0.0 in dev builds.
var AgentVersion = "1.0.0"

// OSInfo matches backend OSInfo schema.
type OSInfo struct {
	Family   string  `json:"family"`
	Name     string  `json:"name"`
	Version  string  `json:"version"`
	Codename *string `json:"codename,omitempty"`
	Arch     string  `json:"arch"`
	CPE      *string `json:"cpe,omitempty"`
}

// KernelBuildInfo matches backend KernelBuildInfo schema.
type KernelBuildInfo struct {
	Release     string  `json:"release"`
	Version     *string `json:"version,omitempty"`
	BuildNumber *string `json:"build_number,omitempty"`
	PatchLevel  *string `json:"patch_level,omitempty"`
}

// CloudIdentityInfo matches backend CloudIdentityInfo schema.
type CloudIdentityInfo struct {
	Provider           string  `json:"provider"`
	InstanceID         string  `json:"instance_id"`
	AccountOrProjectID *string `json:"account_or_project_id,omitempty"`
	Region             *string `json:"region,omitempty"`
	AutoscalingGroup   *string `json:"autoscaling_group,omitempty"`
}

// IdentitySignals matches backend IdentitySignals schema.
type IdentitySignals struct {
	Hostname        string             `json:"hostname"`
	FQDN            *string            `json:"fqdn,omitempty"`
	MachineIDSHA256 string             `json:"machine_id_sha256"`
	BIOSSystemUUID  *string            `json:"bios_system_uuid,omitempty"`
	BootID          string             `json:"boot_id"`
	MACAddresses    []string           `json:"mac_addresses"`
	PrimaryIPs      []string           `json:"primary_ips"`
	Cloud           *CloudIdentityInfo `json:"cloud,omitempty"`
}

// PackageItem matches backend AgentPackageItem schema.
type PackageItem struct {
	Ecosystem    string  `json:"ecosystem"`
	Name         string  `json:"name"`
	Version      string  `json:"version"`
	Release      *string `json:"release,omitempty"`
	Epoch        *string `json:"epoch,omitempty"`
	Architecture string  `json:"architecture"`
	Source       string  `json:"source"`
	PURL         *string `json:"purl,omitempty"`
}

// ListeningPortItem matches backend AgentListeningPortItem schema.
type ListeningPortItem struct {
	Protocol     string  `json:"protocol"`
	BindAddress  string  `json:"bind_address"`
	Port         int     `json:"port"`
	ProcessName  *string `json:"process_name,omitempty"`
	PID          *int    `json:"pid,omitempty"`
	LoopbackOnly bool    `json:"loopback_only"`
}

// ServiceItem matches backend AgentServiceItem schema.
type ServiceItem struct {
	Name        string  `json:"name"`
	DisplayName *string `json:"display_name,omitempty"`
	Status      string  `json:"status"`
	StartMode   string  `json:"start_mode"`
	BinaryPath  *string `json:"binary_path,omitempty"`
}

// ConfigCheckItem matches backend AgentConfigCheckItem schema.
type ConfigCheckItem struct {
	CheckID         string  `json:"check_id"`
	Benchmark       string  `json:"benchmark"`
	Title           string  `json:"title"`
	Status          string  `json:"status"`
	Expected        *string `json:"expected,omitempty"`
	ObservedSummary *string `json:"observed_summary,omitempty"`
	CheckedAt       *string `json:"checked_at,omitempty"`
}

// EnrollRequest matches POST /agent/v1/enroll.
type EnrollRequest struct {
	SchemaVersion      string            `json:"schema_version"`
	EnrollmentToken    string            `json:"enrollment_token"`
	CSRPEM             string            `json:"csr_pem"`
	AuthModePreference string            `json:"auth_mode_preference"`
	PoPPublicKeyJWK    map[string]string `json:"pop_public_key_jwk,omitempty"`
	AgentVersion       string            `json:"agent_version"`
	OS                 OSInfo            `json:"os"`
	IdentitySignals    IdentitySignals   `json:"identity_signals"`
}

// ConfigPublicKeyJWK is an Ed25519 JWK returned during enrollment.
type ConfigPublicKeyJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
}

// EnrollResponse matches POST /agent/v1/enroll response.
type EnrollResponse struct {
	AgentID              string                    `json:"agent_id"`
	TenantID             string                    `json:"tenant_id"`
	OwnerGroupID         string                    `json:"owner_group_id"`
	AssetID              string                    `json:"asset_id"`
	ClientCertificatePEM string                    `json:"client_certificate_pem"`
	CAChainPEM           string                    `json:"ca_chain_pem"`
	CertFingerprint      string                    `json:"certificate_fingerprint_sha256"`
	CertExpiresAt        string                    `json:"certificate_expires_at"`
	ConfigPublicKeys     []ConfigPublicKeyJWK      `json:"config_public_keys"`
	SignedConfig         SignedAgentConfigEnvelope `json:"signed_config"`
	Replayed             bool                      `json:"replayed"`
}

// RotateRequest matches POST /agent/v1/rotate.
type RotateRequest struct {
	SchemaVersion   string            `json:"schema_version"`
	CSRPEM          string            `json:"csr_pem"`
	PoPPublicKeyJWK map[string]string `json:"pop_public_key_jwk,omitempty"`
}

// RotateResponse matches POST /agent/v1/rotate response.
type RotateResponse struct {
	AgentID              string                    `json:"agent_id"`
	ClientCertificatePEM string                    `json:"client_certificate_pem"`
	CAChainPEM           string                    `json:"ca_chain_pem"`
	CertFingerprint      string                    `json:"certificate_fingerprint_sha256"`
	CertExpiresAt        string                    `json:"certificate_expires_at"`
	PreviousGraceUntil   *string                   `json:"previous_cert_grace_until"`
	SignedConfig         SignedAgentConfigEnvelope `json:"signed_config"`
}

// CollectorErrorItem matches AgentCollectorErrorItem.
type CollectorErrorItem struct {
	Collector string `json:"collector"`
	ErrorCode string `json:"error_code"`
}

// HeartbeatResourceUse matches AgentHeartbeatResourceUse.
type HeartbeatResourceUse struct {
	CPUPercentAvg            float64 `json:"cpu_percent_avg"`
	MemoryRSSBytes           int64   `json:"memory_rss_bytes"`
	SpoolQueueDepth          int     `json:"spool_queue_depth"`
	SpoolBytesUsed           int64   `json:"spool_bytes_used"`
	DroppedItemsCount        int     `json:"dropped_items_count"`
	LastCollectionDurationMs *int64  `json:"last_collection_duration_ms,omitempty"`
}

// HeartbeatHealth matches AgentHeartbeatHealth.
type HeartbeatHealth struct {
	Status          string               `json:"status"`
	CollectorErrors []CollectorErrorItem `json:"collector_errors"`
}

// HeartbeatUpdateStatus matches backend AgentHeartbeatUpdateStatus.
type HeartbeatUpdateStatus struct {
	State         string  `json:"state"`
	TargetVersion *string `json:"target_version,omitempty"`
	LastErrorCode *string `json:"last_error_code,omitempty"`
}

// HeartbeatRequest matches POST /agent/v1/heartbeat.
type HeartbeatRequest struct {
	SchemaVersion         string                 `json:"schema_version"`
	SentAt                string                 `json:"sent_at"`
	AgentVersion          string                 `json:"agent_version"`
	UptimeSeconds         int64                  `json:"uptime_seconds"`
	ConfigVersion         int                    `json:"config_version"`
	LastInventorySequence  int                    `json:"last_inventory_sequence"`
	LastSnapshotSHA256     *string                `json:"last_snapshot_sha256,omitempty"`
	CompletedScanNowNonce  *string                `json:"completed_scan_now_nonce,omitempty"`
	UpdateStatus           *HeartbeatUpdateStatus `json:"update_status,omitempty"`
	ResourceUse            HeartbeatResourceUse   `json:"resource_use"`
	Health                 HeartbeatHealth        `json:"health"`
}

// SignedScanNowDirective represents a server-signed one-time flag that ONLY triggers
// the compiled-in fixed read-only collectors. It carries no commands or script paths.
type SignedScanNowDirective struct {
	SchemaVersion    string `json:"schema_version"`
	Action           string `json:"action"`
	CollectorProfile string `json:"collector_profile"`
	AgentID          string `json:"agent_id"`
	TenantID         string `json:"tenant_id"`
	OwnerGroupID     string `json:"owner_group_id"`
	Nonce            string `json:"nonce"`
	IssuedAt         string `json:"issued_at"`
	ExpiresAt        string `json:"expires_at"`
	Algorithm        string `json:"algorithm"`
	KeyID            string `json:"key_id"`
	Signature        string `json:"signature"`
}

// HeartbeatResponse matches POST /agent/v1/heartbeat response.
type HeartbeatResponse struct {
	AgentID                string                    `json:"agent_id"`
	Status                 string                    `json:"status"`
	ServerTime             string                    `json:"server_time"`
	RotationRecommended    bool                      `json:"rotation_recommended"`
	ResyncSnapshotRequired bool                      `json:"resync_snapshot_required"`
	SignedConfig           SignedAgentConfigEnvelope `json:"signed_config"`
	ScanNow                *SignedScanNowDirective   `json:"scan_now,omitempty"`
}

// InventorySnapshotRequest matches POST /agent/v1/inventory full snapshot.
type InventorySnapshotRequest struct {
	SchemaVersion       string              `json:"schema_version"`
	Mode                string              `json:"mode"`
	SnapshotID          string              `json:"snapshot_id"`
	Sequence            int                 `json:"sequence"`
	CollectedAt         string              `json:"collected_at"`
	IdentitySignals     IdentitySignals     `json:"identity_signals"`
	OS                  OSInfo              `json:"os"`
	KernelBuild         KernelBuildInfo     `json:"kernel_build"`
	Packages            []PackageItem       `json:"packages"`
	ListeningPorts      []ListeningPortItem `json:"listening_ports"`
	Services            []ServiceItem       `json:"services"`
	ConfigurationChecks []ConfigCheckItem   `json:"configuration_checks"`
	StateDigestSHA256   string              `json:"state_digest_sha256"`
}

// PackageSectionDiff matches PackageSectionDiff.
type PackageSectionDiff struct {
	Added   []PackageItem `json:"added"`
	Updated []PackageItem `json:"updated"`
	Removed []PackageItem `json:"removed"`
}

// PortSectionDiff matches PortSectionDiff.
type PortSectionDiff struct {
	Added   []ListeningPortItem `json:"added"`
	Updated []ListeningPortItem `json:"updated"`
	Removed []ListeningPortItem `json:"removed"`
}

// ServiceSectionDiff matches ServiceSectionDiff.
type ServiceSectionDiff struct {
	Added   []ServiceItem `json:"added"`
	Updated []ServiceItem `json:"updated"`
	Removed []ServiceItem `json:"removed"`
}

// ConfigCheckSectionDiff matches ConfigCheckSectionDiff.
type ConfigCheckSectionDiff struct {
	Added   []ConfigCheckItem `json:"added"`
	Updated []ConfigCheckItem `json:"updated"`
	Removed []ConfigCheckItem `json:"removed"`
}

// InventoryDeltaRequest matches POST /agent/v1/inventory/delta.
type InventoryDeltaRequest struct {
	SchemaVersion          string                  `json:"schema_version"`
	Mode                   string                  `json:"mode"`
	SnapshotID             string                  `json:"snapshot_id,omitempty"`
	BaseSnapshotID         string                  `json:"base_snapshot_id"`
	BaseSequence           int                     `json:"base_sequence"`
	Sequence               int                     `json:"sequence"`
	CollectedAt            string                  `json:"collected_at"`
	BaseStateDigestSHA256  string                  `json:"base_state_digest_sha256"`
	NewStateDigestSHA256   string                  `json:"new_state_digest_sha256"`
	OS                     *OSInfo                 `json:"os,omitempty"`
	KernelBuild            *KernelBuildInfo        `json:"kernel_build,omitempty"`
	Packages               *PackageSectionDiff     `json:"packages,omitempty"`
	ListeningPorts         *PortSectionDiff        `json:"listening_ports,omitempty"`
	Services               *ServiceSectionDiff     `json:"services,omitempty"`
	ConfigurationChecks    *ConfigCheckSectionDiff `json:"configuration_checks,omitempty"`
}

// InventoryIngestResponse matches server ingest response.
type InventoryIngestResponse struct {
	AgentID           string `json:"agent_id"`
	AssetID           string `json:"asset_id"`
	SnapshotID        string `json:"snapshot_id"`
	Mode              string `json:"mode"`
	Sequence          int    `json:"sequence"`
	StateDigestSHA256 string `json:"state_digest_sha256"`
	Deduplicated      bool   `json:"deduplicated"`
	Replayed          bool   `json:"replayed"`
	PackagesTotal     int    `json:"packages_total"`
	PortsTotal        int    `json:"ports_total"`
	ConfigChecksTotal int    `json:"config_checks_total"`
	RetainedSnapshots int    `json:"retained_snapshots"`
	ReceivedAt        string `json:"received_at"`
}

// ScheduleConfig defines signed collection intervals.
type ScheduleConfig struct {
	HeartbeatIntervalSeconds int `json:"heartbeat_interval_seconds"`
	DeltaIntervalSeconds     int `json:"delta_interval_seconds"`
	SnapshotIntervalHours    int `json:"snapshot_interval_hours"`
	JitterPercent            int `json:"jitter_percent"`
}

// EnabledCollectorsConfig defines which compiled-in read-only collectors run.
type EnabledCollectorsConfig struct {
	OS                      bool     `json:"os"`
	Packages                bool     `json:"packages"`
	PackageEcosystems       []string `json:"package_ecosystems"`
	ListeningPorts          bool     `json:"listening_ports"`
	Services                bool     `json:"services"`
	ConfigurationChecks     bool     `json:"configuration_checks"`
	ConfigurationBenchmarks []string `json:"configuration_benchmarks"`
}

// ResourceLimitsConfig bounds memory/CPU/spool.
type ResourceLimitsConfig struct {
	MaxCPUPercent int `json:"max_cpu_percent"`
	MaxMemoryMB   int `json:"max_memory_mb"`
	MaxSpoolMB    int `json:"max_spool_mb"`
}

// UpdatePolicyConfig controls signed update channel visibility.
type UpdatePolicyConfig struct {
	Channel       string  `json:"channel"`
	PinnedVersion *string `json:"pinned_version"`
	AutoUpdate    bool    `json:"auto_update"`
}

// PolicyConfig matches backend AgentPolicyConfig.
type PolicyConfig struct {
	MinAgentVersion   *string                 `json:"min_agent_version"`
	Schedule          ScheduleConfig          `json:"schedule"`
	EnabledCollectors EnabledCollectorsConfig `json:"enabled_collectors"`
	ResourceLimits    ResourceLimitsConfig    `json:"resource_limits"`
	UpdatePolicy      UpdatePolicyConfig      `json:"update_policy"`
}

// SignedAgentConfigEnvelope matches SignedAgentConfigEnvelope.
type SignedAgentConfigEnvelope struct {
	SchemaVersion string       `json:"schema_version"`
	AgentID       string       `json:"agent_id"`
	TenantID      string       `json:"tenant_id"`
	OwnerGroupID  string       `json:"owner_group_id"`
	ConfigVersion int          `json:"config_version"`
	IssuedAt      string       `json:"issued_at"`
	ExpiresAt     string       `json:"expires_at"`
	Algorithm     string       `json:"algorithm"`
	KeyID         string       `json:"key_id"`
	Signature     string       `json:"signature"`
	Config        PolicyConfig `json:"config"`
}

// ReleaseArtifact describes a single signed downloadable artifact for a target OS/arch.
type ReleaseArtifact struct {
	OS              string  `json:"os"`
	Arch            string  `json:"arch"`
	PackageType     string  `json:"package_type"`
	DownloadURL     string  `json:"download_url"`
	SHA256          string  `json:"sha256"`
	SizeBytes       int64   `json:"size_bytes"`
	Signature       *string `json:"signature,omitempty"`
	CosignBundleURL *string `json:"cosign_bundle_url,omitempty"`
}

// SignedReleaseManifest matches backend SignedAgentReleaseManifest.
type SignedReleaseManifest struct {
	SchemaVersion       string            `json:"schema_version"`
	Version             string            `json:"version"`
	Channel             string            `json:"channel"`
	MinSupportedVersion *string           `json:"min_supported_version,omitempty"`
	IssuedAt            string            `json:"issued_at"`
	ExpiresAt           string            `json:"expires_at"`
	Algorithm           string            `json:"algorithm"`
	KeyID               string            `json:"key_id"`
	Signature           string            `json:"signature"`
	Artifacts           []ReleaseArtifact `json:"artifacts"`
}

// UpdateManifestPollResponse matches GET /agent/v1/update-manifest.
type UpdateManifestPollResponse struct {
	SchemaVersion       string                 `json:"schema_version"`
	AgentID             string                 `json:"agent_id"`
	CurrentVersion      string                 `json:"current_version"`
	UpdateAvailable     bool                   `json:"update_available"`
	UpdateRequired      bool                   `json:"update_required"`
	MinSupportedVersion *string                `json:"min_supported_version,omitempty"`
	Channel             string                 `json:"channel"`
	RolloutCohortBucket int                    `json:"rollout_cohort_bucket"`
	Manifest            *SignedReleaseManifest `json:"manifest,omitempty"`
}

// ProblemDetails matches RFC 9457 error envelope returned by the Kavach API.
type ProblemDetails struct {
	Type      string `json:"type"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	Detail    string `json:"detail"`
	Instance  string `json:"instance"`
	Code      string `json:"code"`
	RequestID string `json:"request_id"`
}
