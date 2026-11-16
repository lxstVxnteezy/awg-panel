// Package awg drives an AmneziaWG interface through amneziawg-tools
// (awg, awg-quick). Going through the tools instead of talking to the core
// directly is what makes every core work: the kernel module (netlink), the
// official amneziawg-go and the fork (UAPI socket) all look the same to awg.
package awg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

// Runner runs a command; replaced in tests.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

// ExecRunner runs real commands.
type ExecRunner struct{}

// Verbose logs every command the panel runs (name, arguments, time,
// error; never the output, which can hold keys): the debug mode.
var Verbose atomic.Bool

func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	start := time.Now()
	err := cmd.Run()
	if Verbose.Load() && name != "journalctl" {
		log.Printf("debug: run %s %s: %v, %d bytes out, %v", name, strings.Join(args, " "), err, out.Len(), time.Since(start).Round(time.Millisecond))
	}
	if err != nil {
		return out.String(), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

// Manager controls one interface.
type Manager struct {
	Interface string
	ConfDir   string // /etc/amnezia/amneziawg
	Run       Runner
	// Systemd brings the interface up through awg-quick@<if>, which also
	// restores it after a reboot. Without systemd (containers) awg-quick
	// is called directly.
	Systemd bool
}

func New(iface, confDir string) *Manager {
	_, err := os.Stat("/run/systemd/system")
	return &Manager{Interface: iface, ConfDir: confDir, Run: ExecRunner{}, Systemd: err == nil}
}

func (m *Manager) ConfPath() string { return filepath.Join(m.ConfDir, m.Interface+".conf") }

// ReadConfig returns the current config file ("" if there is none yet).
func (m *Manager) ReadConfig() (string, error) {
	b, err := os.ReadFile(m.ConfPath())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(b), err
}

// WriteConfig atomically replaces the interface config (it holds the
// private key, so 0600).
func (m *Manager) WriteConfig(content string) error {
	if err := os.MkdirAll(m.ConfDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(m.ConfDir, "."+m.Interface+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), m.ConfPath())
}

func (m *Manager) IsUp(ctx context.Context) bool {
	_, err := m.Run.Run(ctx, "awg", "show", m.Interface)
	return err == nil
}

// Up brings the interface up from its config file.
func (m *Manager) Up(ctx context.Context) error {
	if m.Systemd {
		_, err := m.Run.Run(ctx, "systemctl", "enable", "--now", "awg-quick@"+m.Interface)
		return err
	}
	_, err := m.Run.Run(ctx, "awg-quick", "up", m.Interface)
	return err
}

func (m *Manager) Down(ctx context.Context) error {
	if m.Systemd {
		_, err := m.Run.Run(ctx, "systemctl", "disable", "--now", "awg-quick@"+m.Interface)
		return err
	}
	_, err := m.Run.Run(ctx, "awg-quick", "down", m.Interface)
	return err
}

// Restart re-creates the interface. Needed when interface settings that
// syncconf cannot change live (Address, MTU, PostUp) changed.
func (m *Manager) Restart(ctx context.Context) error {
	if m.Systemd {
		_, err := m.Run.Run(ctx, "systemctl", "restart", "awg-quick@"+m.Interface)
		return err
	}
	if m.IsUp(ctx) {
		if _, err := m.Run.Run(ctx, "awg-quick", "down", m.Interface); err != nil {
			return err
		}
	}
	_, err := m.Run.Run(ctx, "awg-quick", "up", m.Interface)
	return err
}

// Sync applies the config file to a running interface without dropping
// the other clients (awg syncconf only touches what changed). A stopped
// interface is left alone.
func (m *Manager) Sync(ctx context.Context) error {
	if !m.IsUp(ctx) {
		return nil
	}
	// awg-quick strip removes the awg-quick-only keys (Address, MTU, ...).
	// Its output is taken first: with a bare <(awg-quick strip ...) a
	// failing strip goes unnoticed and syncconf gets an empty config,
	// which removes every peer.
	script := fmt.Sprintf(`conf=$(awg-quick strip %[1]s) || exit 1
[ -n "$conf" ] || { echo "awg-quick strip %[1]s printed nothing" >&2; exit 1; }
awg syncconf %[1]s <(printf '%%s\n' "$conf")`, m.Interface)
	_, err := m.Run.Run(ctx, "bash", "-c", script)
	return err
}

// Dump returns the peers of the running interface.
func (m *Manager) Dump(ctx context.Context) ([]store.PeerStat, error) {
	out, err := m.Run.Run(ctx, "awg", "show", m.Interface, "dump")
	if err != nil {
		// ExecRunner includes the command output, which can contain keys.
		return nil, errors.New("awg show dump failed")
	}
	return ParseDump(out)
}

// ParseDump parses `awg show <if> dump`. The interface line (first) has a
// different number of fields in every AWG version, so it is skipped; the
// peer lines end with handshake, rx, tx, keepalive in every version.
func ParseDump(out string) ([]store.PeerStat, error) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) == 0 || lines[0] == "" {
		return nil, errors.New("empty dump")
	}
	var stats []store.PeerStat
	for i, line := range lines[1:] {
		f := strings.Split(line, "\t")
		if len(f) < 8 {
			return nil, fmt.Errorf("invalid peer field count on dump line %d", i+2)
		}
		n := len(f)
		hs, err1 := strconv.ParseInt(f[n-4], 10, 64)
		rx, err2 := strconv.ParseInt(f[n-3], 10, 64)
		tx, err3 := strconv.ParseInt(f[n-2], 10, 64)
		if err := errors.Join(err1, err2, err3); err != nil {
			return nil, fmt.Errorf("invalid peer counters on dump line %d", i+2)
		}
		st := store.PeerStat{PublicKey: f[0], Rx: rx, Tx: tx}
		if f[2] != "(none)" {
			st.Endpoint = f[2]
		}
		if hs > 0 {
			st.LastHandshake = time.Unix(hs, 0)
		}
		stats = append(stats, st)
	}
	return stats, nil
}

// CoreInfo describes the installed AmneziaWG core.
type CoreInfo struct {
	Tools        string // `awg --version`, "" if missing
	KernelModule bool   // amneziawg kernel module loaded
	ModuleVer    string
	Userspace    string // `amneziawg-go --version` first line, "" if missing
	Fork         bool   // the userspace binary is the lxstVxnteezy fork
	Systemd      bool
}

// Kind is a short description of the core in use.
func (c CoreInfo) Kind() string {
	switch {
	case c.KernelModule:
		return "kernel module " + c.ModuleVer
	case c.Userspace != "" && c.Fork:
		return strings.Replace(c.Userspace, " (lxstVxnteezy fork)", "", 1) + " (форк)"
	case c.Userspace != "":
		return c.Userspace + " (официальный)"
	}
	return "not installed"
}

// Detect looks at what is installed.
func (m *Manager) Detect(ctx context.Context) CoreInfo {
	var c CoreInfo
	c.Systemd = m.Systemd
	if out, err := m.Run.Run(ctx, "awg", "--version"); err == nil {
		c.Tools = firstLine(out)
	}
	if v, err := os.ReadFile("/sys/module/amneziawg/version"); err == nil {
		c.KernelModule = true
		c.ModuleVer = strings.TrimSpace(string(v))
	} else if _, err := os.Stat("/sys/module/amneziawg"); err == nil {
		c.KernelModule = true
	}
	impl := os.Getenv("WG_QUICK_USERSPACE_IMPLEMENTATION")
	if impl == "" {
		impl = "amneziawg-go"
	}
	if out, err := m.Run.Run(ctx, impl, "--version"); err == nil {
		c.Userspace = firstLine(out)
		// the fork announces itself in --version (see its version.go)
		c.Fork = strings.Contains(out, "lxst")
	}
	return c
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(s)
}
