package updater

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	agentcrypto "github.com/jyotirmoyb/kavach/agent/internal/crypto"
	"github.com/jyotirmoyb/kavach/agent/internal/protocol"
)

const updateStateFileName = "update_state.json"

// UpdateState tracks staged updates, A/B backup paths, boot attempt counters,
// and previously rolled-back versions persisted atomically across restarts.
type UpdateState struct {
	PendingVersion   string                          `json:"pending_version,omitempty"`
	PreviousVersion  string                          `json:"previous_version,omitempty"`
	BackupBinaryPath string                          `json:"backup_binary_path,omitempty"`
	TargetBinaryPath string                          `json:"target_binary_path,omitempty"`
	HealthDeadline   *time.Time                      `json:"health_deadline,omitempty"`
	BootAttempts     int                             `json:"boot_attempts,omitempty"`
	RejectedVersions []string                        `json:"rejected_versions,omitempty"`
	LastStatus       *protocol.HeartbeatUpdateStatus `json:"last_status,omitempty"`
	UpdatedAt        time.Time                       `json:"updated_at"`
}

func LoadUpdateState(stateDir string) (UpdateState, error) {
	path := filepath.Join(stateDir, updateStateFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return UpdateState{}, nil
		}
		return UpdateState{}, err
	}
	var st UpdateState
	if err := json.Unmarshal(raw, &st); err != nil {
		return UpdateState{}, err
	}
	return st, nil
}

func SaveUpdateState(stateDir string, st UpdateState) error {
	st.UpdatedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return agentcrypto.WriteFileAtomic0600(filepath.Join(stateDir, updateStateFileName), raw)
}

func (st *UpdateState) MarkRejected(version string) {
	v := strings.TrimSpace(version)
	if v == "" {
		return
	}
	for _, existing := range st.RejectedVersions {
		if protocol.CompareSemver(existing, v) == 0 {
			return
		}
	}
	st.RejectedVersions = append(st.RejectedVersions, v)
	// Keep bounded history.
	if len(st.RejectedVersions) > 20 {
		st.RejectedVersions = st.RejectedVersions[len(st.RejectedVersions)-20:]
	}
}

// CleanStaleTmpFiles removes partial downloads and temp staging files left by interrupted updates.
func CleanStaleTmpFiles(stateDir string) {
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "update-download-") || strings.HasPrefix(name, "update-stage-") || strings.HasPrefix(name, ".tmp-") {
			_ = os.RemoveAll(filepath.Join(stateDir, name))
		}
	}
}
