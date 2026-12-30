package collectors

import "testing"

func TestComplianceChecksFixtures(t *testing.T) {
	sshd := []byte("# sshd config\nPermitRootLogin no\nPasswordAuthentication yes\n")
	res := EvaluateLinuxSshdConfig(sshd)
	if res[0].CheckID != "KVC-LNX-SSH-001" || res[0].Status != "pass" {
		t.Fatalf("expected SSH-001 pass, got %+v", res[0])
	}
	if res[1].CheckID != "KVC-LNX-SSH-002" || res[1].Status != "fail" {
		t.Fatalf("expected SSH-002 fail, got %+v", res[1])
	}

	loginDefs := EvaluateLinuxPassMaxDays([]byte("PASS_MAX_DAYS\t90\n"))
	if loginDefs.Status != "pass" {
		t.Fatalf("expected AUTH-001 pass, got %+v", loginDefs)
	}

	tr, fl := true, false
	win := EvaluateWindowsCompliance(&tr, &tr, &fl, nil)
	if win[0].Status != "pass" || win[2].Status != "fail" || win[3].Status != "not_applicable" {
		t.Fatalf("unexpected windows compliance results: %+v", win)
	}
}
