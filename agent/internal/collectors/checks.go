package collectors

import (
	"bufio"
	"bytes"
	"context"
	"strings"
	"time"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

const baselineBenchmark = "kavach_linux_baseline"

// CollectConfigurationChecks executes strictly read-only host hardening checks,
// tagging each finding with a stable check_id and concise non-sensitive summary.
func CollectConfigurationChecks(ctx context.Context, env Env, distroID string) []protocol.ConfigCheckItem {
	now := time.Now().UTC()
	if env.Now != nil {
		now = env.Now().UTC()
	}
	ts := now.Format(time.RFC3339)

	checks := []protocol.ConfigCheckItem{
		checkSSHRootLogin(env, ts),
		checkSSHPasswordAuth(env, ts),
		checkHostFirewall(ctx, env, ts),
		checkUnattendedUpdates(env, distroID, ts),
		checkDiskEncryption(env, ts),
	}
	return checks
}

func readSSHDirective(env Env, key string) (foundFile bool, val string, source string) {
	files := []string{"/etc/ssh/sshd_config"}
	if entries, err := env.readDir("/etc/ssh/sshd_config.d"); err == nil {
		for _, de := range entries {
			if !de.IsDir() && strings.HasSuffix(de.Name(), ".conf") {
				files = append(files, "/etc/ssh/sshd_config.d/"+de.Name())
			}
		}
	}

	target := strings.ToLower(key)
	for _, fpath := range files {
		raw, err := env.readFile(fpath)
		if err != nil {
			continue
		}
		foundFile = true
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if hash := strings.IndexByte(line, '#'); hash != -1 {
				line = strings.TrimSpace(line[:hash])
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.ToLower(fields[0]) == target {
				// First match wins in OpenSSH sshd_config unless inside Match block; track first explicit setting if unset.
				if val == "" {
					val = strings.ToLower(fields[1])
					source = fpath
				}
			}
		}
	}
	return foundFile, val, source
}

func checkSSHRootLogin(env Env, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-LIN-SSH-001",
		Benchmark: baselineBenchmark,
		Title:     "SSH root login disabled (PermitRootLogin no)",
		Expected:  strPtr("PermitRootLogin no"),
		CheckedAt: &ts,
	}
	found, val, src := readSSHDirective(env, "PermitRootLogin")
	if !found {
		item.Status = "not_applicable"
		item.ObservedSummary = strPtr("sshd_config not present on host")
		return item
	}
	switch val {
	case "no":
		item.Status = "pass"
		item.ObservedSummary = strPtr(truncate("PermitRootLogin=no in "+src, 160))
	case "prohibit-password", "without-password", "forced-commands-only":
		item.Status = "warn"
		item.ObservedSummary = strPtr(truncate("PermitRootLogin="+val+" (keys allowed) in "+src, 160))
	case "":
		item.Status = "fail"
		item.ObservedSummary = strPtr("PermitRootLogin not explicitly set (defaults to prohibit-password/yes)")
	default:
		item.Status = "fail"
		item.ObservedSummary = strPtr(truncate("PermitRootLogin="+val+" in "+src, 160))
	}
	return item
}

func checkSSHPasswordAuth(env Env, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-LIN-SSH-002",
		Benchmark: baselineBenchmark,
		Title:     "SSH password authentication disabled (PasswordAuthentication no)",
		Expected:  strPtr("PasswordAuthentication no"),
		CheckedAt: &ts,
	}
	found, val, src := readSSHDirective(env, "PasswordAuthentication")
	if !found {
		item.Status = "not_applicable"
		item.ObservedSummary = strPtr("sshd_config not present on host")
		return item
	}
	switch val {
	case "no":
		item.Status = "pass"
		item.ObservedSummary = strPtr(truncate("PasswordAuthentication=no in "+src, 160))
	case "":
		item.Status = "fail"
		item.ObservedSummary = strPtr("PasswordAuthentication not explicitly disabled (OpenSSH defaults to yes)")
	default:
		item.Status = "fail"
		item.ObservedSummary = strPtr(truncate("PasswordAuthentication="+val+" in "+src, 160))
	}
	return item
}

func checkHostFirewall(ctx context.Context, env Env, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-LIN-FW-001",
		Benchmark: baselineBenchmark,
		Title:     "Host firewall enabled and active (ufw/firewalld/nftables/iptables)",
		Expected:  strPtr("At least one active host firewall control enabled"),
		CheckedAt: &ts,
	}

	if raw, err := env.readFile("/etc/ufw/ufw.conf"); err == nil {
		if strings.Contains(strings.ToLower(string(raw)), "enabled=yes") {
			item.Status = "pass"
			item.ObservedSummary = strPtr("ufw enabled in /etc/ufw/ufw.conf")
			return item
		}
	}
	if _, err := env.stat("/run/firewalld/firewalld.pid"); err == nil {
		item.Status = "pass"
		item.ObservedSummary = strPtr("firewalld daemon active (/run/firewalld/firewalld.pid)")
		return item
	}
	if raw, err := env.readFile("/etc/firewalld/firewalld.conf"); err == nil && len(raw) > 0 {
		// Config present; check systemd state fixture or command if available.
		if env.LookPath != nil && env.RunReadCmd != nil {
			if bin, lerr := env.LookPath("firewall-cmd"); lerr == nil {
				if out, rerr := env.RunReadCmd(ctx, bin, "--state"); rerr == nil && strings.Contains(string(out), "running") {
					item.Status = "pass"
					item.ObservedSummary = strPtr("firewalld state=running")
					return item
				}
			}
		}
	}
	if _, err := env.stat("/sys/module/nf_tables"); err == nil {
		if raw, rerr := env.readFile("/etc/nftables.conf"); rerr == nil && strings.Contains(string(raw), "table ") {
			item.Status = "pass"
			item.ObservedSummary = strPtr("nf_tables kernel module loaded and /etc/nftables.conf configured")
			return item
		}
	}
	if raw, err := env.readFile("/etc/awall/optional"); err == nil && len(raw) > 0 {
		item.Status = "pass"
		item.ObservedSummary = strPtr("Alpine awall rules configured")
		return item
	}

	item.Status = "fail"
	item.ObservedSummary = strPtr("No active ufw, firewalld, or configured nftables firewall detected")
	return item
}

func checkUnattendedUpdates(env Env, distroID, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-LIN-UPD-001",
		Benchmark: baselineBenchmark,
		Title:     "Unattended security updates configured",
		Expected:  strPtr("Automatic security package updates enabled"),
		CheckedAt: &ts,
	}

	// Debian / Ubuntu check
	if raw, err := env.readFile("/etc/apt/apt.conf.d/20auto-upgrades"); err == nil {
		txt := strings.ToLower(string(raw))
		if strings.Contains(txt, `unattended-upgrade "1"`) || strings.Contains(txt, `unattended-upgrade "always"`) {
			item.Status = "pass"
			item.ObservedSummary = strPtr("APT::Periodic::Unattended-Upgrade \"1\" configured")
			return item
		}
		item.Status = "fail"
		item.ObservedSummary = strPtr("20auto-upgrades present but Unattended-Upgrade is disabled")
		return item
	}
	if _, err := env.stat("/etc/apt"); err == nil {
		item.Status = "fail"
		item.ObservedSummary = strPtr("/etc/apt/apt.conf.d/20auto-upgrades missing; unattended-upgrades not enabled")
		return item
	}

	// RHEL / Rocky / Fedora check
	if raw, err := env.readFile("/etc/dnf/automatic.conf"); err == nil {
		txt := strings.ToLower(string(raw))
		if strings.Contains(txt, "apply_updates = yes") || strings.Contains(txt, "apply_updates=yes") {
			item.Status = "pass"
			item.ObservedSummary = strPtr("dnf-automatic apply_updates = yes configured")
			return item
		}
		item.Status = "fail"
		item.ObservedSummary = strPtr("/etc/dnf/automatic.conf present but apply_updates != yes")
		return item
	}
	if _, err := env.stat("/etc/dnf"); err == nil || distroID == "rhel" || distroID == "rocky" {
		item.Status = "fail"
		item.ObservedSummary = strPtr("dnf-automatic configuration not enabled")
		return item
	}

	// Alpine Linux check
	if _, err := env.stat("/lib/apk/db/installed"); err == nil || distroID == "alpine" {
		if entries, derr := env.readDir("/etc/periodic/daily"); derr == nil {
			for _, de := range entries {
				if strings.Contains(strings.ToLower(de.Name()), "apk") {
					item.Status = "pass"
					item.ObservedSummary = strPtr("Alpine daily apk security update cron present")
					return item
				}
			}
		}
		item.Status = "warn"
		item.ObservedSummary = strPtr("No automated apk upgrade script in /etc/periodic/daily")
		return item
	}

	item.Status = "not_applicable"
	item.ObservedSummary = strPtr("Supported package updater configuration not detected")
	return item
}

func checkDiskEncryption(env Env, ts string) protocol.ConfigCheckItem {
	item := protocol.ConfigCheckItem{
		CheckID:   "KAVACH-LIN-ENC-001",
		Benchmark: baselineBenchmark,
		Title:     "Disk encryption (LUKS / dm-crypt) present",
		Expected:  strPtr("Encrypted root or data volume via dm-crypt/LUKS"),
		CheckedAt: &ts,
	}

	if blkEntries, err := env.readDir("/sys/block"); err == nil {
		for _, blk := range blkEntries {
			uuidRaw, uerr := env.readFile("/sys/block/" + blk.Name() + "/dm/uuid")
			if uerr == nil && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(string(uuidRaw))), "CRYPT-") {
				item.Status = "pass"
				item.ObservedSummary = strPtr(truncate("dm-crypt/LUKS device detected on "+blk.Name(), 160))
				return item
			}
		}
	}

	if raw, err := env.readFile("/etc/crypttab"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" && !strings.HasPrefix(line, "#") {
				item.Status = "pass"
				item.ObservedSummary = strPtr("Encrypted mapping configured in /etc/crypttab")
				return item
			}
		}
	}

	if mounts, err := env.readFile("/proc/mounts"); err == nil {
		mstr := string(mounts)
		if strings.Contains(mstr, "/dev/mapper/") && (strings.Contains(mstr, "luks") || strings.Contains(mstr, "crypt")) {
			item.Status = "pass"
			item.ObservedSummary = strPtr("Mounted dm-crypt device present in /proc/mounts")
			return item
		}
		if strings.Contains(mstr, "overlay / overlay") {
			item.Status = "not_applicable"
			item.ObservedSummary = strPtr("Container overlay rootfs; host block encryption managed externally")
			return item
		}
	}

	item.Status = "fail"
	item.ObservedSummary = strPtr("No CRYPT-LUKS dm-crypt devices or /etc/crypttab mappings found")
	return item
}
