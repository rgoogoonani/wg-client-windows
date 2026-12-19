//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
	"github.com/rgoogoonani/wg-client-windows/internal/ipc"
	"github.com/rgoogoonani/wg-client-windows/internal/service"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

// dataDirSDDL restricts the data folder to SYSTEM and Administrators.
const dataDirSDDL = "O:SYG:SYD:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"

// DataDir is %ProgramData%\Green Ping Client.
func DataDir() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, app.Name), nil
}

func ensureDataDir() (string, error) {
	dir, err := DataDir()
	if err != nil {
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString(dataDirSDDL)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		// Take over the first beta's data (profiles, usage, settings).
		legacy := filepath.Join(filepath.Dir(dir), app.LegacyName)
		if st, err := os.Stat(legacy); err == nil && st.IsDir() && os.Rename(legacy, dir) == nil {
			dacl, _, _ := sd.DACL()
			_ = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
			return dir, nil
		}
		sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		p, _ := windows.UTF16PtrFromString(dir)
		if err := windows.CreateDirectory(p, sa); err != nil {
			return "", err
		}
	} else {
		// Re-apply the protection in case it was loosened.
		dacl, _, _ := sd.DACL()
		_ = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	}
	return dir, nil
}

type winService struct{ elog *eventlog.Log }

func (s *winService) Execute(args []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	dir, err := ensureDataDir()
	if err != nil {
		s.logError("data folder: %v", err)
		return true, 1
	}
	service.ProbeAfterUp = awg.PinToPhysical
	driver, ov := newWindowsDriver(dir)
	core, err := service.New(service.Options{
		DataDir:   dir,
		Protector: store.DPAPIProtector{},
		Driver:    driver,
		ProbeOVPN: func(ctx context.Context, req *tunnel.Request) (tunnel.Conn, error) {
			c, err := ov.Probe(ctx, req)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
	})
	if err != nil {
		s.logError("starting: %v", err)
		return true, 2
	}
	ln, err := ipc.Listen(app.PipeName)
	if err != nil {
		s.logError("named pipe: %v", err)
		return true, 3
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- ipc.Serve(ctx, ln, core, core.Bus) }()
	core.Start()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent}

loop:
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				break loop
			case svc.PowerEvent:
				// Re-resolve and rebind after waking from sleep.
				if c.EventType == 0x12 /* PBT_APMRESUMEAUTOMATIC */ {
					if conn, _ := core.Manager.ActiveConn(); conn != nil {
						go conn.Refresh()
					}
				}
			}
		case err := <-served:
			s.logError("named pipe server stopped: %v", err)
			break loop
		}
	}
	status <- svc.Status{State: svc.StopPending, WaitHint: 15000}
	cancel()
	core.Stop()
	return false, 0
}

func (s *winService) logError(format string, args ...any) {
	if s.elog != nil {
		s.elog.Error(1, fmt.Sprintf(format, args...))
	}
}

func runService() error {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isSvc {
		return errors.New("/service must be started by the service manager")
	}
	elog, _ := eventlog.Open(app.ServiceName)
	defer func() {
		if elog != nil {
			elog.Close()
		}
	}()
	return svc.Run(app.ServiceName, &winService{elog: elog})
}

func installService() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	for _, name := range []string{app.ServiceName, app.LegacyServiceName} {
		if s, err := m.OpenService(name); err == nil {
			// Upgrade: stop and remove the old registration first.
			stopService(s)
			_ = s.Delete()
			s.Close()
			time.Sleep(time.Second)
		}
	}
	_ = eventlog.Remove(app.LegacyServiceName)
	s, err := m.CreateService(app.ServiceName, exe, mgr.Config{
		DisplayName:      app.Name,
		Description:      "Keeps Green Ping Client VPN connections, usage statistics and settings.",
		StartType:        mgr.StartAutomatic,
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		Dependencies:     []string{"Nsi", "TcpIp"},
		SidType:          windows.SERVICE_SID_TYPE_UNRESTRICTED,
		DelayedAutoStart: false,
	}, "/service")
	if err != nil {
		return err
	}
	defer s.Close()
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)
	_ = eventlog.InstallAsEventCreate(app.ServiceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	return s.Start()
}

func stopService(s *mgr.Service) {
	st, err := s.Control(svc.Stop)
	if err != nil {
		return
	}
	for i := 0; i < 60 && st.State != svc.Stopped; i++ {
		time.Sleep(250 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return
		}
	}
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(app.ServiceName)
	if err != nil {
		return nil
	}
	defer s.Close()
	stopService(s)
	_ = eventlog.Remove(app.ServiceName)
	return s.Delete()
}
