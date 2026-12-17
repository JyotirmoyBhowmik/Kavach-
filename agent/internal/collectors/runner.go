package collectors

import (
	"context"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

// Options toggles enabled read-only collectors from signed server policy & local config.
type Options struct {
	EnableOS             bool
	EnablePackages       bool
	PackageEcosystems    []string
	IncludeSnap          bool
	IncludeFlatpak       bool
	IncludeWUA           bool
	EnableListeningPorts bool
	EnableServices       bool
	EnableConfigChecks   bool
}

// DefaultOptions enables all requested host collectors (WUA on Windows defaults off unless opted in).
func DefaultOptions(includeSnap, includeFlatpak bool) Options {
	return Options{
		EnableOS:             true,
		EnablePackages:       true,
		IncludeSnap:          includeSnap,
		IncludeFlatpak:       includeFlatpak,
		IncludeWUA:           false,
		EnableListeningPorts: true,
		EnableServices:       true,
		EnableConfigChecks:   true,
	}
}

// DefaultWindowsOptions enables all standard Windows collectors plus optional WUA missing-update scanning.
func DefaultWindowsOptions(includeWUA bool) Options {
	return Options{
		EnableOS:             true,
		EnablePackages:       true,
		IncludeWUA:           includeWUA,
		EnableListeningPorts: true,
		EnableServices:       true,
		EnableConfigChecks:   true,
	}
}

// Result contains the complete inventory snapshot plus non-fatal collector telemetry.
type Result struct {
	Snapshot        protocol.InventorySnapshotRequest
	CollectorErrors []protocol.CollectorErrorItem
	DurationMs      int64
}

// CollectAll executes all enabled read-only collectors (Linux or Windows) and computes StateDigestSHA256.
func CollectAll(ctx context.Context, env Env, opts Options, sequence int) (Result, error) {
	start := time.Now()
	now := time.Now().UTC()
	if env.Now != nil {
		now = env.Now().UTC()
	}

	snapID, err := protocol.NewUUIDv4()
	if err != nil {
		return Result{}, err
	}

	isWindows := env.effectivePlatform() == "windows"
	if isWindows && env.WinData == nil {
		env.WinData = loadLiveWindowsData(ctx, env, opts)
	}

	var colErrors []protocol.CollectorErrorItem
	identity := CollectIdentity(env)

	var osInfo protocol.OSInfo
	var kernel protocol.KernelBuildInfo
	if opts.EnableOS {
		var osErr error
		osInfo, kernel, osErr = CollectOSAndKernel(env)
		if osErr != nil {
			colErrors = append(colErrors, protocol.CollectorErrorItem{
				Collector: "os",
				ErrorCode: "OS_READ_ERROR",
			})
		}
	} else {
		fam := "linux"
		if isWindows {
			fam = "windows"
		}
		osInfo = protocol.OSInfo{Family: fam, Name: fam, Version: "unknown", Arch: normArch(env.GoArch)}
		kernel = protocol.KernelBuildInfo{Release: "unknown"}
	}

	packages := []protocol.PackageItem{}
	if opts.EnablePackages {
		var warns []string
		if isWindows {
			packages, warns = collectWindowsPackages(env.WinData, opts.PackageEcosystems, opts.IncludeWUA)
		} else {
			packages, warns = CollectPackages(ctx, env, osInfo.Name, opts.PackageEcosystems, opts.IncludeSnap, opts.IncludeFlatpak)
		}
		if len(warns) > 0 && len(packages) == 0 {
			colErrors = append(colErrors, protocol.CollectorErrorItem{
				Collector: "packages",
				ErrorCode: "PACKAGE_COLLECT_WARN",
			})
		}
	}

	ports := []protocol.ListeningPortItem{}
	if opts.EnableListeningPorts {
		var portErr error
		if isWindows {
			ports, portErr = collectWindowsListeningPorts(env.WinData)
		} else {
			ports, portErr = CollectListeningPorts(env)
		}
		if portErr != nil {
			ports = []protocol.ListeningPortItem{}
			colErrors = append(colErrors, protocol.CollectorErrorItem{
				Collector: "listening_ports",
				ErrorCode: "PORT_COLLECT_ERROR",
			})
		}
	}

	services := []protocol.ServiceItem{}
	if opts.EnableServices {
		var svcErr error
		if isWindows {
			services, svcErr = collectWindowsServices(env.WinData)
		} else {
			services, svcErr = CollectServices(ctx, env)
		}
		if svcErr != nil {
			services = []protocol.ServiceItem{}
			colErrors = append(colErrors, protocol.CollectorErrorItem{
				Collector: "services",
				ErrorCode: "SERVICE_COLLECT_ERROR",
			})
		}
	}

	checks := []protocol.ConfigCheckItem{}
	if opts.EnableConfigChecks {
		if isWindows {
			checks = collectWindowsConfigChecks(env, env.WinData, opts.IncludeWUA)
		} else {
			checks = CollectConfigurationChecks(ctx, env, osInfo.Name)
		}
	}

	digest := protocol.ComputeStateDigest(osInfo, kernel, packages, ports, services, checks)
	snap := protocol.InventorySnapshotRequest{
		SchemaVersion:       protocol.SchemaVersion,
		Mode:                "full",
		SnapshotID:          snapID,
		Sequence:            sequence,
		CollectedAt:         now.Format(time.RFC3339),
		IdentitySignals:     identity,
		OS:                  osInfo,
		KernelBuild:         kernel,
		Packages:            packages,
		ListeningPorts:      ports,
		Services:            services,
		ConfigurationChecks: checks,
		StateDigestSHA256:   digest,
	}

	return Result{
		Snapshot:        snap,
		CollectorErrors: colErrors,
		DurationMs:      time.Since(start).Milliseconds(),
	}, nil
}
