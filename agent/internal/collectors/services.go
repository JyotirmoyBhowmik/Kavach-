package collectors

import (
	"bufio"
	"bytes"
	"context"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

const maxReportedServices = 2048

// CollectServices gathers running/enabled Linux services from systemd or OpenRC (Alpine),
// stripping CLI arguments from binary paths so no embedded secrets ever leave the host.
func CollectServices(ctx context.Context, env Env) ([]protocol.ServiceItem, error) {
	// Fixture overrides allow deterministic systemd testing without a live PID 1 daemon.
	if unitRaw, err := env.readFile("/run/systemd/kavach-list-units.txt"); err == nil {
		unitFilesRaw, _ := env.readFile("/etc/systemd/kavach-list-unit-files.txt")
		items := ParseSystemdOutputs(unitRaw, unitFilesRaw, env)
		return capServices(items), nil
	}

	if _, err := env.stat("/run/systemd/system"); err == nil && env.LookPath != nil && env.RunReadCmd != nil {
		if scBin, lerr := env.LookPath("systemctl"); lerr == nil {
			unitsRaw, uerr := env.RunReadCmd(ctx, scBin, "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain")
			unitFilesRaw, _ := env.RunReadCmd(ctx, scBin, "list-unit-files", "--type=service", "--no-legend", "--no-pager")
			if uerr == nil || len(unitsRaw) > 0 {
				return capServices(ParseSystemdOutputs(unitsRaw, unitFilesRaw, env)), nil
			}
		}
	}

	// Alpine / OpenRC fallback: purely filesystem-based.
	if _, err := env.stat("/etc/runlevels"); err == nil {
		return capServices(collectOpenRCServices(env)), nil
	}
	return []protocol.ServiceItem{}, nil
}

// ParseSystemdOutputs parses `systemctl list-units` and `systemctl list-unit-files`.
func ParseSystemdOutputs(unitsRaw, unitFilesRaw []byte, env Env) []protocol.ServiceItem {
	startModes := make(map[string]string)
	ufScan := bufio.NewScanner(bytes.NewReader(unitFilesRaw))
	for ufScan.Scan() {
		fields := strings.Fields(strings.TrimSpace(ufScan.Text()))
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSuffix(fields[0], ".service")
		startModes[name] = mapSystemdStartMode(fields[1])
	}

	seen := make(map[string]protocol.ServiceItem)
	uScan := bufio.NewScanner(bytes.NewReader(unitsRaw))
	for uScan.Scan() {
		line := strings.TrimSpace(uScan.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		unitName := strings.TrimSuffix(fields[0], ".service")
		active := strings.ToLower(fields[2])
		sub := strings.ToLower(fields[3])

		status := "unknown"
		switch {
		case active == "active" && (sub == "running" || sub == "exited" || sub == "listening"):
			status = "running"
		case active == "failed" || sub == "failed":
			status = "failed"
		case active == "inactive" || sub == "dead":
			status = "stopped"
		}

		sm := startModes[unitName]
		if sm == "" {
			sm = "unknown"
		}

		var descPtr *string
		if len(fields) > 4 {
			d := truncate(strings.Join(fields[4:], " "), 200)
			descPtr = &d
		}
		binPath := findSystemdExecStart(env, unitName)

		seen[unitName] = protocol.ServiceItem{
			Name:        truncate(unitName, 160),
			DisplayName: descPtr,
			Status:      status,
			StartMode:   sm,
			BinaryPath:  binPath,
		}
	}

	out := make([]protocol.ServiceItem, 0, len(seen))
	for _, item := range seen {
		out = append(out, item)
	}
	return out
}

func mapSystemdStartMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "enabled", "enabled-runtime", "alias":
		return "auto"
	case "disabled", "masked", "masked-runtime":
		return "disabled"
	case "static":
		return "static"
	case "indirect", "generated":
		return "manual"
	default:
		return "unknown"
	}
}

func findSystemdExecStart(env Env, unit string) *string {
	candidates := []string{
		"/etc/systemd/system/" + unit + ".service",
		"/lib/systemd/system/" + unit + ".service",
		"/usr/lib/systemd/system/" + unit + ".service",
	}
	for _, p := range candidates {
		raw, err := env.readFile(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if strings.HasPrefix(line, "ExecStart=") {
				val := strings.TrimSpace(strings.TrimPrefix(line, "ExecStart="))
				val = strings.TrimLeft(val, "@-!:+")
				// Strip all CLI arguments cleanly so no secret args are transmitted.
				if sp := strings.IndexAny(val, " \t"); sp != -1 {
					val = val[:sp]
				}
				if val != "" {
					res := truncate(val, 256)
					return &res
				}
			}
		}
	}
	return nil
}

func collectOpenRCServices(env Env) []protocol.ServiceItem {
	autoServices := make(map[string]bool)
	for _, rl := range []string{"sysinit", "boot", "default"} {
		if entries, err := env.readDir("/etc/runlevels/" + rl); err == nil {
			for _, de := range entries {
				autoServices[de.Name()] = true
			}
		}
	}
	started := make(map[string]bool)
	if entries, err := env.readDir("/run/openrc/started"); err == nil {
		for _, de := range entries {
			started[de.Name()] = true
		}
	}
	serviceSet := make(map[string]bool)
	if entries, err := env.readDir("/etc/init.d"); err == nil {
		for _, de := range entries {
			if !de.IsDir() {
				serviceSet[de.Name()] = true
			}
		}
	}
	for k := range autoServices {
		serviceSet[k] = true
	}
	for k := range started {
		serviceSet[k] = true
	}

	var out []protocol.ServiceItem
	for name := range serviceSet {
		status := "stopped"
		if started[name] {
			status = "running"
		}
		startMode := "manual"
		if autoServices[name] {
			startMode = "auto"
		}
		initPath := filepath.Clean("/etc/init.d/" + name)
		out = append(out, protocol.ServiceItem{
			Name:       truncate(name, 160),
			Status:     status,
			StartMode:  startMode,
			BinaryPath: strPtr(initPath),
		})
	}
	return out
}

func capServices(items []protocol.ServiceItem) []protocol.ServiceItem {
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
	if len(items) > maxReportedServices {
		return items[:maxReportedServices]
	}
	return items
}
