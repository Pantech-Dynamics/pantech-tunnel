//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Install creates and starts a Windows service that restarts on failure.
func Install(s Spec) (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	if err := CheckWindowsServiceExecutable(s.Executable, os.Getenv); err != nil {
		return "", err
	}
	m, err := mgr.Connect()
	if err != nil {
		return "", fmt.Errorf("connecting to the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	name := WindowsServiceName(s.Name)
	if existing, err := m.OpenService(name); err == nil {
		existing.Close()
		return "", fmt.Errorf("service %s already exists; uninstall it first", name)
	}
	service, err := m.CreateService(name, s.Executable, mgr.Config{
		DisplayName: "Pantech Tunnel " + s.Name,
		Description: "Serves the Pantech Tunnel " + s.Name + " from this machine.",
		StartType:   mgr.StartAutomatic,
	}, WindowsArgs(s)...)
	if err != nil {
		return "", err
	}
	defer service.Close()
	_ = service.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 86400)
	return name, service.Start()
}

// Uninstall stops and deletes the service.
func Uninstall(name string, _ bool) error {
	if !safeName.MatchString(name) {
		return errors.New("service name must be a tunnel name")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	service, err := m.OpenService(WindowsServiceName(name))
	if err != nil {
		return err
	}
	defer service.Close()
	_, _ = service.Control(svc.Stop)
	return service.Delete()
}

// Status reports the service's state.
func Status(name string, _ bool) (string, error) {
	if !safeName.MatchString(name) {
		return "", errors.New("service name must be a tunnel name")
	}
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	service, err := m.OpenService(WindowsServiceName(name))
	if err != nil {
		return "", err
	}
	defer service.Close()
	st, err := service.Query()
	if err != nil {
		return "", err
	}
	states := map[svc.State]string{svc.Stopped: "stopped", svc.StartPending: "starting", svc.StopPending: "stopping", svc.Running: "running"}
	if s, ok := states[st.State]; ok {
		return WindowsServiceName(name) + ": " + s, nil
	}
	return fmt.Sprintf("%s: state %d", WindowsServiceName(name), st.State), nil
}

// RunAsService speaks the service manager's protocol and runs fn until
// the manager asks the service to stop.
func RunAsService(name string, fn func(stop <-chan struct{}) error) error {
	return svc.Run(WindowsServiceName(name), &handler{fn: fn})
}

type handler struct {
	fn func(stop <-chan struct{}) error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- h.fn(stop) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			if err != nil {
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				close(stop)
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}
