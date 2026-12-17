//go:build windows

package winsvc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"unsafe"
)

var (
	modAdvapi32Svc                     = syscall.NewLazyDLL("advapi32.dll")
	procStartServiceCtrlDispatcherW    = modAdvapi32Svc.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW  = modAdvapi32Svc.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus               = modAdvapi32Svc.NewProc("SetServiceStatus")
)

const (
	serviceWin32OwnProcess = 0x00000010

	serviceStopped     = 0x00000001
	serviceStartPending = 0x00000002
	serviceStopPending  = 0x00000003
	serviceRunning     = 0x00000004

	serviceAcceptStop        = 0x00000001
	serviceAcceptShutdown    = 0x00000004
	serviceControlStop       = 0x00000001
	serviceControlShutdown   = 0x00000005
	serviceControlInterrogate = 0x00000004

	errFailedServiceControllerConnect = syscall.Errno(1063)
)

type serviceTableEntry struct {
	ServiceName *uint16
	ServiceProc uintptr
}

type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

var (
	svcMu      sync.Mutex
	activeName string
	activeRun  func(context.Context) error
	activeErr  error
)

// RunIfService attempts to register with the Windows Service Control Manager (SCM).
// When launched interactively in a console (ERROR_FAILED_SERVICE_CONTROLLER_CONNECT),
// it returns handled=false, err=nil so the caller proceeds in CLI mode.
func RunIfService(serviceName string, run func(context.Context) error) (handled bool, err error) {
	namePtr, err := syscall.UTF16PtrFromString(serviceName)
	if err != nil {
		return false, err
	}

	svcMu.Lock()
	activeName = serviceName
	activeRun = run
	activeErr = nil
	svcMu.Unlock()

	entry := [2]serviceTableEntry{
		{
			ServiceName: namePtr,
			ServiceProc: syscall.NewCallback(serviceMain),
		},
		{},
	}

	r1, _, callErr := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&entry[0])))
	if r1 == 0 {
		if errors.Is(callErr, errFailedServiceControllerConnect) {
			return false, nil
		}
		return true, fmt.Errorf("StartServiceCtrlDispatcherW(%s): %w", serviceName, callErr)
	}

	svcMu.Lock()
	runErr := activeErr
	svcMu.Unlock()
	return true, runErr
}

func serviceMain(_ uint32, _ **uint16) uintptr {
	svcMu.Lock()
	svcName := activeName
	runFn := activeRun
	svcMu.Unlock()

	namePtr, err := syscall.UTF16PtrFromString(svcName)
	if err != nil {
		return 0
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var statusHandle uintptr
	handler := syscall.NewCallback(func(control uint32, _ uint32, _ uintptr, _ uintptr) uintptr {
		switch control {
		case serviceControlStop, serviceControlShutdown:
			setStatus(statusHandle, serviceStopPending, 0, 1, 15000, 0)
			cancel()
		case serviceControlInterrogate:
			// Return NO_ERROR.
		}
		return 0
	})

	h, _, _ := procRegisterServiceCtrlHandlerExW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		handler,
		0,
	)
	if h == 0 {
		svcMu.Lock()
		activeErr = fmt.Errorf("RegisterServiceCtrlHandlerExW(%s) failed", svcName)
		svcMu.Unlock()
		return 0
	}
	statusHandle = h

	setStatus(statusHandle, serviceStartPending, 0, 1, 10000, 0)
	setStatus(statusHandle, serviceRunning, serviceAcceptStop|serviceAcceptShutdown, 0, 0, 0)

	runErr := runFn(ctx)

	exitCode := uint32(0)
	if runErr != nil {
		exitCode = 1
	}
	setStatus(statusHandle, serviceStopped, 0, 0, 0, exitCode)

	svcMu.Lock()
	activeErr = runErr
	svcMu.Unlock()
	return 0
}

func setStatus(handle uintptr, state, accepted, checkPoint, waitHint, win32Exit uint32) {
	st := serviceStatus{
		ServiceType:      serviceWin32OwnProcess,
		CurrentState:     state,
		ControlsAccepted: accepted,
		Win32ExitCode:    win32Exit,
		CheckPoint:       checkPoint,
		WaitHint:         waitHint,
	}
	_, _, _ = procSetServiceStatus.Call(handle, uintptr(unsafe.Pointer(&st)))
}
