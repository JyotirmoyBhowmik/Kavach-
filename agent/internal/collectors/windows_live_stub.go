//go:build !windows

package collectors

import "context"

func loadLiveWindowsData(_ context.Context, _ Env, _ Options) *WindowsHostData {
	return nil
}
