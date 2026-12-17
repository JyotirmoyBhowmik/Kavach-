//go:build windows

package config

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"unsafe"
)

const (
	DefaultConfigPath = `C:\ProgramData\Kavach\agent\agent.conf`
	DefaultStateDir   = `C:\ProgramData\Kavach\agent\state`
	DefaultSpoolDir   = `C:\ProgramData\Kavach\agent\spool`
)

var (
	modAdvapi32                                 = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSDToSDW                    = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl               = modAdvapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW                   = modAdvapi32.NewProc("SetNamedSecurityInfoW")
)

const (
	sddlRevision1                = 1
	seFileObject                 = 1
	daclSecurityInformation      = 0x00000004
	protectedDaclSecurityInfo    = 0x80000000
	restrictedSystemAdminSDDL    = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
)

// ValidateStrictFilePermissions ensures the target config or secret file is a regular file
// and not a symlink or NTFS reparse point.
func ValidateStrictFilePermissions(path string, info fs.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("insecure config %q: symlinks are not permitted", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("insecure config %q: must be a regular file", path)
	}
	if data, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		const fileAttributeReparsePoint = 0x0400
		if data.FileAttributes&fileAttributeReparsePoint != 0 {
			return fmt.Errorf("insecure config %q: NTFS reparse points are not permitted", path)
		}
	}
	return nil
}

// EnsureRestrictedACL sets a protected Windows DACL granting Full Control strictly to
// NT AUTHORITY\SYSTEM and BUILTIN\Administrators, stripping inheritance and standard user access.
func EnsureRestrictedACL(path string, _ bool) error {
	sddlPtr, err := syscall.UTF16PtrFromString(restrictedSystemAdminSDDL)
	if err != nil {
		return err
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}

	var pSD uintptr
	r1, _, callErr := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		uintptr(sddlRevision1),
		uintptr(unsafe.Pointer(&pSD)),
		0,
	)
	if r1 == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW(%q): %w", path, callErr)
	}
	defer syscall.LocalFree(syscall.Handle(pSD))

	var present, defaulted int32
	var pDacl uintptr
	r2, _, callErr2 := procGetSecurityDescriptorDacl.Call(
		pSD,
		uintptr(unsafe.Pointer(&present)),
		uintptr(unsafe.Pointer(&pDacl)),
		uintptr(unsafe.Pointer(&defaulted)),
	)
	if r2 == 0 || present == 0 || pDacl == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl(%q): %w", path, callErr2)
	}

	ret, _, _ := procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		uintptr(daclSecurityInformation|protectedDaclSecurityInfo),
		0,
		0,
		pDacl,
		0,
	)
	if ret != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW(%q): win32 error %d", path, ret)
	}
	return nil
}
