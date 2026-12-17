package collectors

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

const maxReportedPorts = 2048

type procOwner struct {
	pid  int
	name string
}

// CollectListeningPorts reads /proc/net/{tcp,tcp6,udp,udp6} and maps socket inodes to owning PID & process basename.
// Note: Reading /proc/<pid>/fd of other users' processes requires CAP_DAC_READ_SEARCH + CAP_SYS_PTRACE;
// when unprivileged, sockets are still reported with null pid/process_name.
func CollectListeningPorts(env Env) ([]protocol.ListeningPortItem, error) {
	inodeMap := buildSocketInodeMap(env)
	tables := []struct {
		path      string
		proto     string
		isIPv6    bool
		listenHex string
	}{
		{"/proc/net/tcp", "tcp", false, "0A"},
		{"/proc/net/tcp6", "tcp6", true, "0A"},
		{"/proc/net/udp", "udp", false, "07"},
		{"/proc/net/udp6", "udp6", true, "07"},
	}

	seen := make(map[string]protocol.ListeningPortItem)
	var readAny bool
	var lastErr error

	for _, tbl := range tables {
		raw, err := env.readFile(tbl.path)
		if err != nil {
			lastErr = err
			continue
		}
		readAny = true
		items := ParseProcNetTable(raw, tbl.proto, tbl.isIPv6, tbl.listenHex, inodeMap)
		for _, item := range items {
			k := fmt.Sprintf("%s\x00%s\x00%d", item.Protocol, item.BindAddress, item.Port)
			if _, ok := seen[k]; !ok {
				seen[k] = item
			}
		}
	}

	if !readAny && lastErr != nil {
		return nil, lastErr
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

// ParseProcNetTable parses a /proc/net/{tcp,tcp6,udp,udp6} table into normalized ListeningPortItems.
func ParseProcNetTable(raw []byte, proto string, isIPv6 bool, wantStateHex string, inodeMap map[string]procOwner) []protocol.ListeningPortItem {
	var out []protocol.ListeningPortItem
	sc := bufio.NewScanner(bytes.NewReader(raw))
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first && strings.HasPrefix(line, "sl") {
			first = false
			continue
		}
		first = false
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		stateHex := strings.ToUpper(fields[3])
		if stateHex != wantStateHex {
			continue
		}
		ip, port, ok := parseProcHexAddr(fields[1], isIPv6)
		if !ok || (strings.HasPrefix(proto, "udp") && port == 0) {
			continue
		}
		inode := fields[9]
		var pidPtr *int
		var procPtr *string
		if owner, found := inodeMap[inode]; found {
			pid := owner.pid
			pidPtr = &pid
			if owner.name != "" {
				n := truncate(owner.name, 128)
				procPtr = &n
			}
		}
		out = append(out, protocol.ListeningPortItem{
			Protocol:     proto,
			BindAddress:  truncate(ip.String(), 45),
			Port:         port,
			ProcessName:  procPtr,
			PID:          pidPtr,
			LoopbackOnly: ip.IsLoopback(),
		})
	}
	return out
}

func parseProcHexAddr(hexPair string, isIPv6 bool) (net.IP, int, bool) {
	parts := strings.SplitN(hexPair, ":", 2)
	if len(parts) != 2 {
		return nil, 0, false
	}
	port64, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil || port64 < 0 || port64 > 65535 {
		return nil, 0, false
	}
	ipBytes, err := hex.DecodeString(parts[0])
	if err != nil {
		return nil, 0, false
	}
	if !isIPv6 {
		if len(ipBytes) != 4 {
			return nil, 0, false
		}
		// Linux /proc/net/tcp encodes IPv4 as a little-endian 32-bit integer on x86_64/arm64.
		ip := net.IPv4(ipBytes[3], ipBytes[2], ipBytes[1], ipBytes[0])
		return ip, int(port64), true
	}
	if len(ipBytes) != 16 {
		return nil, 0, false
	}
	// Linux /proc/net/tcp6 encodes four 32-bit words in host byte order.
	be := make([]byte, 16)
	for w := 0; w < 4; w++ {
		off := w * 4
		be[off+0] = ipBytes[off+3]
		be[off+1] = ipBytes[off+2]
		be[off+2] = ipBytes[off+1]
		be[off+3] = ipBytes[off+0]
	}
	ip := net.IP(be)
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip, int(port64), true
}

func buildSocketInodeMap(env Env) map[string]procOwner {
	owners := make(map[string]procOwner)
	procEntries, err := env.readDir("/proc")
	if err != nil {
		return owners
	}
	for _, pe := range procEntries {
		if !pe.IsDir() {
			continue
		}
		pid, convErr := strconv.Atoi(pe.Name())
		if convErr != nil || pid <= 0 {
			continue
		}
		fdDir := "/proc/" + pe.Name() + "/fd"
		fds, fdErr := env.readDir(fdDir)
		if fdErr != nil {
			continue // Gracefully degrade if unprivileged and /proc/<pid>/fd is EACCES.
		}
		commRaw, commErr := env.readFile("/proc/" + pe.Name() + "/comm")
		comm := ""
		if commErr == nil {
			comm = strings.TrimSpace(string(commRaw))
		}
		for _, fd := range fds {
			target, linkErr := env.readlink(fdDir + "/" + fd.Name())
			if linkErr != nil {
				continue
			}
			if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
				inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
				if inode != "" {
					owners[inode] = procOwner{pid: pid, name: comm}
				}
			}
		}
	}
	return owners
}
