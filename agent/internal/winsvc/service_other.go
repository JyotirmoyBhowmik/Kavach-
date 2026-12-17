//go:build !windows

package winsvc

import "context"

// RunIfService is a no-op on non-Windows platforms and always returns handled=false.
func RunIfService(_ string, _ func(context.Context) error) (handled bool, err error) {
	return false, nil
}
