// Package host reports the state of the server operating system that
// matters for its security (kernel, pending reboot, automatic security
// updates) and reboots it.
package host

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Runner runs a command; replaced in tests.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

// AutoUpdates is the state of unattended-upgrades.
type AutoUpdates string

const (
	AutoOn      AutoUpdates = "on"
	AutoOff     AutoUpdates = "off"     // installed, but apt does not run it
	AutoMissing AutoUpdates = "missing" // unattended-upgrades is not installed
	AutoUnknown AutoUpdates = "unknown" // not Debian/Ubuntu, or apt-config failed
)

// Info is what the server page shows.
type Info struct {
	OS             string // PRETTY_NAME
	Kernel         string // running kernel release
	Uptime         time.Duration
	RebootRequired bool
	RebootPackages []string // what asked for the reboot, when the system says
	AutoUpdates    AutoUpdates
	CanReboot      bool // systemd is there to reboot cleanly and bring the interface back
}

type Host struct {
	Root    string // "/" in production, a temp dir in tests
	Run     Runner
	Systemd bool
	// Delay before the reboot, so the HTTP response gets out first.
	Delay time.Duration
}

func New(run Runner) *Host {
	_, err := os.Stat("/run/systemd/system")
	return &Host{Root: "/", Run: run, Systemd: err == nil, Delay: 2 * time.Second}
}

func (h *Host) path(p string) string { return filepath.Join(h.Root, p) }

func (h *Host) read(p string) string {
	b, err := os.ReadFile(h.path(p))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Info reads the current state; missing pieces stay empty.
func (h *Host) Info(ctx context.Context) Info {
	in := Info{Kernel: h.read("proc/sys/kernel/osrelease"), CanReboot: h.Systemd}
	if f, err := os.Open(h.path("etc/os-release")); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
				in.OS = strings.Trim(v, `"'`)
			}
		}
		f.Close()
	}
	if up, _, ok := strings.Cut(h.read("proc/uptime"), " "); ok {
		if sec, err := strconv.ParseFloat(up, 64); err == nil {
			in.Uptime = time.Duration(sec) * time.Second
		}
	}
	// Debian/Ubuntu: update-notifier-common and needrestart create these
	if _, err := os.Stat(h.path("var/run/reboot-required")); err == nil {
		in.RebootRequired = true
		for _, p := range strings.Fields(h.read("var/run/reboot-required.pkgs")) {
			if !contains(in.RebootPackages, p) {
				in.RebootPackages = append(in.RebootPackages, p)
			}
		}
	}
	in.AutoUpdates = h.autoUpdates(ctx)
	return in
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func (h *Host) autoUpdates(ctx context.Context) AutoUpdates {
	if _, err := os.Stat(h.path("etc/debian_version")); err != nil {
		return AutoUnknown
	}
	if _, err := os.Stat(h.path("usr/bin/unattended-upgrade")); err != nil {
		return AutoMissing
	}
	// apt merges every apt.conf.d file: ask it instead of parsing them
	out, err := h.Run.Run(ctx, "apt-config", "shell", "V", "APT::Periodic::Unattended-Upgrade")
	if err != nil {
		return AutoUnknown
	}
	v := strings.Trim(strings.TrimPrefix(strings.TrimSpace(out), "V="), `'"`)
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return AutoOn
	}
	return AutoOff
}

// Reboot reboots the server after Delay. awg-quick@<if> and awg-panel are
// enabled units, so the interface and the panel come back by themselves.
func (h *Host) Reboot(ctx context.Context) error {
	if !h.Systemd {
		return ErrNoSystemd
	}
	go func() {
		time.Sleep(h.Delay)
		// the request context is gone by now
		h.Run.Run(context.Background(), "systemctl", "reboot")
	}()
	return nil
}

type hostError string

func (e hostError) Error() string { return string(e) }

const ErrNoSystemd = hostError("без systemd панель не перезагружает сервер: интерфейс не поднимется сам")
