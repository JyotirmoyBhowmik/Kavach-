package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

var macRegex = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)

// CollectIdentity gathers non-PII host identity signals; raw machine-id / MachineGuid is always SHA-256 hashed on-device.
func CollectIdentity(env Env) protocol.IdentitySignals {
	if env.effectivePlatform() == "windows" {
		data := env.WinData
		if data == nil {
			data = loadLiveWindowsData(context.Background(), env, Options{})
		}
		return collectWindowsIdentity(env, data)
	}
	hostname := "unknown-host"
	if env.Hostname != nil {
		if h, err := env.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			hostname = truncate(strings.TrimSpace(h), 255)
		}
	} else if b, err := env.readFile("/etc/hostname"); err == nil && strings.TrimSpace(string(b)) != "" {
		hostname = truncate(strings.TrimSpace(string(b)), 255)
	}

	var fqdn *string
	if strings.Contains(hostname, ".") {
		f := hostname
		fqdn = &f
	}

	// Never transmit raw /etc/machine-id; always hash on device.
	rawMachineID := ""
	if b, err := env.readFile("/etc/machine-id"); err == nil {
		rawMachineID = strings.TrimSpace(string(b))
	} else if b, err := env.readFile("/var/lib/dbus/machine-id"); err == nil {
		rawMachineID = strings.TrimSpace(string(b))
	}

	var biosUUID *string
	if b, err := env.readFile("/sys/class/dmi/id/product_uuid"); err == nil {
		u := truncate(strings.TrimSpace(string(b)), 64)
		if u != "" {
			biosUUID = &u
		}
	}

	if rawMachineID == "" {
		// Minimal containers without /etc/machine-id fall back to stable hashed DMI/hostname.
		fallback := hostname
		if biosUUID != nil {
			fallback = *biosUUID + ":" + hostname
		}
		rawMachineID = fallback
	}
	midSum := sha256.Sum256([]byte(rawMachineID))
	machineIDHash := hex.EncodeToString(midSum[:])

	bootID := "unknown"
	if b, err := env.readFile("/proc/sys/kernel/random/boot_id"); err == nil && strings.TrimSpace(string(b)) != "" {
		bootID = truncate(strings.TrimSpace(string(b)), 64)
	}

	macs, ips := collectNetworkSignals(env)
	return protocol.IdentitySignals{
		Hostname:        hostname,
		FQDN:            fqdn,
		MachineIDSHA256: machineIDHash,
		BIOSSystemUUID:  biosUUID,
		BootID:          bootID,
		MACAddresses:    macs,
		PrimaryIPs:      ips,
	}
}

func collectNetworkSignals(env Env) ([]string, []string) {
	macSet := make(map[string]struct{})
	ipSet := make(map[string]struct{})
	if env.Interfaces != nil {
		ifaces, err := env.Interfaces()
		if err == nil {
			for _, iface := range ifaces {
				if iface.Flags&net.FlagLoopback != 0 {
					continue
				}
				if len(iface.HardwareAddr) == 6 {
					mac := strings.ToLower(fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
						iface.HardwareAddr[0], iface.HardwareAddr[1], iface.HardwareAddr[2],
						iface.HardwareAddr[3], iface.HardwareAddr[4], iface.HardwareAddr[5]))
					if macRegex.MatchString(mac) && mac != "00:00:00:00:00:00" {
						macSet[mac] = struct{}{}
					}
				}
				if env.AddrsForIf != nil {
					if addrs, addrErr := env.AddrsForIf(iface); addrErr == nil {
						for _, a := range addrs {
							var ip net.IP
							switch v := a.(type) {
							case *net.IPNet:
								ip = v.IP
							case *net.IPAddr:
								ip = v.IP
							}
							if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
								continue
							}
							ipSet[truncate(ip.String(), 45)] = struct{}{}
						}
					}
				}
			}
		}
	}

	macs := make([]string, 0, len(macSet))
	for m := range macSet {
		macs = append(macs, m)
	}
	sort.Strings(macs)
	if len(macs) > 16 {
		macs = macs[:16]
	}

	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	if len(ips) > 16 {
		ips = ips[:16]
	}
	return macs, ips
}
