package collectors

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// ComplianceCheckResult represents a single read-only configuration assessment outcome.
type ComplianceCheckResult struct {
	CheckID  string `json:"check_id"`
	Status   string `json:"status"` // "pass" | "fail" | "not_applicable"
	Evidence string `json:"evidence"`
}

// EvaluateLinuxSshdConfig checks PermitRootLogin and PasswordAuthentication read-only.
func EvaluateLinuxSshdConfig(raw []byte) []ComplianceCheckResult {
	var rootLogin, passAuth string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "permitrootlogin":
			rootLogin = strings.ToLower(fields[1])
		case "passwordauthentication":
			passAuth = strings.ToLower(fields[1])
		}
	}

	rootRes := ComplianceCheckResult{CheckID: "KVC-LNX-SSH-001", Status: "not_applicable", Evidence: "PermitRootLogin not set"}
	if rootLogin != "" {
		if rootLogin == "no" {
			rootRes.Status = "pass"
			rootRes.Evidence = "PermitRootLogin " + rootLogin
		} else {
			rootRes.Status = "fail"
			rootRes.Evidence = "PermitRootLogin " + rootLogin
		}
	}

	passRes := ComplianceCheckResult{CheckID: "KVC-LNX-SSH-002", Status: "not_applicable", Evidence: "PasswordAuthentication not set"}
	if passAuth != "" {
		if passAuth == "no" {
			passRes.Status = "pass"
			passRes.Evidence = "PasswordAuthentication " + passAuth
		} else {
			passRes.Status = "fail"
			passRes.Evidence = "PasswordAuthentication " + passAuth
		}
	}
	return []ComplianceCheckResult{rootRes, passRes}
}

// EvaluateLinuxPassMaxDays checks PASS_MAX_DAYS <= 90 in /etc/login.defs.
func EvaluateLinuxPassMaxDays(raw []byte) ComplianceCheckResult {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "PASS_MAX_DAYS" {
			days, err := strconv.Atoi(fields[1])
			if err != nil {
				return ComplianceCheckResult{CheckID: "KVC-LNX-AUTH-001", Status: "not_applicable", Evidence: line}
			}
			if days > 0 && days <= 90 {
				return ComplianceCheckResult{CheckID: "KVC-LNX-AUTH-001", Status: "pass", Evidence: line}
			}
			return ComplianceCheckResult{CheckID: "KVC-LNX-AUTH-001", Status: "fail", Evidence: line}
		}
	}
	return ComplianceCheckResult{CheckID: "KVC-LNX-AUTH-001", Status: "not_applicable", Evidence: "PASS_MAX_DAYS missing"}
}

// EvaluateWindowsCompliance checks BitLocker, Firewall, SMBv1, and Defender read-only booleans.
func EvaluateWindowsCompliance(bitlocker, firewall, smbv1Disabled, defender *bool) []ComplianceCheckResult {
	eval := func(id string, v *bool, label string) ComplianceCheckResult {
		if v == nil {
			return ComplianceCheckResult{CheckID: id, Status: "not_applicable", Evidence: label + " not collected"}
		}
		if *v {
			return ComplianceCheckResult{CheckID: id, Status: "pass", Evidence: label + "=true"}
		}
		return ComplianceCheckResult{CheckID: id, Status: "fail", Evidence: label + "=false"}
	}
	return []ComplianceCheckResult{
		eval("KVC-WIN-ENC-001", bitlocker, "bitlocker_enabled"),
		eval("KVC-WIN-FW-001", firewall, "firewall_all_profiles"),
		eval("KVC-WIN-SMB-001", smbv1Disabled, "smbv1_disabled"),
		eval("KVC-WIN-EDR-001", defender, "defender_realtime"),
	}
}
