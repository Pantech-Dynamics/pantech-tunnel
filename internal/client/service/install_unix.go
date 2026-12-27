//go:build !windows

package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Install writes the unit or agent and starts it.
func Install(s Spec) (string, error) {
	switch runtime.GOOS {
	case "linux":
		unit, err := SystemdUnit(s)
		if err != nil {
			return "", err
		}
		path, scope, err := systemdPath(s.Name, s.User != "")
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
			return "", err
		}
		if err := systemctl(scope, "daemon-reload"); err != nil {
			return "", err
		}
		return path, systemctl(scope, "enable", "--now", SystemdUnitName(s.Name))
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		logPath := filepath.Join(home, "Library", "Logs", "pantech-tunnel-"+s.Name+".log")
		plist, err := LaunchdPlist(s, logPath)
		if err != nil {
			return "", err
		}
		path := filepath.Join(home, "Library", "LaunchAgents", LaunchdLabel(s.Name)+".plist")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
			return "", err
		}
		_ = run("launchctl", "bootout", launchdTarget(s.Name))
		return path, run("launchctl", "bootstrap", "gui/"+strconv.Itoa(os.Getuid()), path)
	}
	return "", fmt.Errorf("services are not supported on %s", runtime.GOOS)
}

// Uninstall stops and removes the unit or agent.
func Uninstall(name string, system bool) error {
	if !safeName.MatchString(name) {
		return errors.New("service name must be a tunnel name")
	}
	switch runtime.GOOS {
	case "linux":
		path, scope, err := systemdPath(name, system)
		if err != nil {
			return err
		}
		_ = systemctl(scope, "disable", "--now", SystemdUnitName(name))
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return systemctl(scope, "daemon-reload")
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		_ = run("launchctl", "bootout", launchdTarget(name))
		err = os.Remove(filepath.Join(home, "Library", "LaunchAgents", LaunchdLabel(name)+".plist"))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return fmt.Errorf("services are not supported on %s", runtime.GOOS)
}

// Status returns the service manager's own description.
func Status(name string, system bool) (string, error) {
	if !safeName.MatchString(name) {
		return "", errors.New("service name must be a tunnel name")
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		_, scope, err := systemdPath(name, system)
		if err != nil {
			return "", err
		}
		cmd = exec.Command("systemctl", append(scope, "status", "--no-pager", SystemdUnitName(name))...)
	case "darwin":
		cmd = exec.Command("launchctl", "print", launchdTarget(name))
	default:
		return "", fmt.Errorf("services are not supported on %s", runtime.GOOS)
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// RunAsService is only meaningful on Windows.
func RunAsService(string, func(stop <-chan struct{}) error) error {
	return errors.New("service run is only used by the Windows service manager")
}

func systemdPath(name string, system bool) (string, []string, error) {
	if system {
		return filepath.Join("/etc/systemd/system", SystemdUnitName(name)), nil, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", nil, err
	}
	return filepath.Join(dir, "systemd", "user", SystemdUnitName(name)), []string{"--user"}, nil
}

func systemctl(scope []string, args ...string) error {
	return run("systemctl", append(append([]string{}, scope...), args...)...)
}

func launchdTarget(name string) string {
	return "gui/" + strconv.Itoa(os.Getuid()) + "/" + LaunchdLabel(name)
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
