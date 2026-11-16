package host

import (
	"os"
	"path/filepath"
	"testing"
)

const procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
   1: 0100007F:5FB7 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0000000000000000 100 0 0 10 0
   2: 0B00A8C0:01BB 0500A8C0:D431 01 00000000:00000000 00:00000000 00000000     0        0 1003 1 0000000000000000 20 4 30 10 -1
   3: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004 1 0000000000000000 100 0 0 10 0
`

const procUDP = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  10: 00000000:01BB 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2001 2 0000000000000000 0
  11: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 0 2 0000000000000000 0
  12: 0100007F:20FB 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2002 2 0000000000000000 0
`

const procUDP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000000000000000000000000000:CA6C 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 0 2 0000000000000000 0
   1: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2003 2 0000000000000000 0
`

func TestListeners(t *testing.T) {
	root := t.TempDir()
	write(t, root, "proc/net/tcp", procTCP)
	write(t, root, "proc/net/udp", procUDP)
	write(t, root, "proc/net/udp6", procUDP6)
	proc := func(pid, comm string, inodes ...string) {
		write(t, root, "proc/"+pid+"/comm", comm+"\n")
		dir := filepath.Join(root, "proc", pid, "fd")
		os.MkdirAll(dir, 0o755)
		for i, ino := range inodes {
			os.Symlink("socket:["+ino+"]", filepath.Join(dir, string(rune('3'+i))))
		}
		os.Symlink("/dev/null", filepath.Join(dir, "0"))
	}
	proc("100", "sshd", "1001")
	proc("200", "caddy", "1004", "1002")
	proc("300", "amneziawg-go", "2001")
	proc("400", "xray", "1003")

	ls, err := (&Host{Root: root}).Listeners()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Listener{}
	for _, l := range ls {
		got[l.Proto+" "+l.Addr.String()] = l
	}
	want := map[string]string{
		"tcp 0.0.0.0:22":    "sshd",
		"tcp 0.0.0.0:443":   "caddy",
		"udp 0.0.0.0:443":   "amneziawg-go",
		"udp 0.0.0.0:51820": "",
		"udp [::]:51820":    "",
	}
	if len(got) != len(want) {
		t.Fatalf("listeners %v", ls)
	}
	for k, comm := range want {
		l, ok := got[k]
		if !ok || l.Process != comm {
			t.Errorf("%s: %+v", k, l)
		}
	}
	if !got["udp 0.0.0.0:51820"].Kernel || got["udp 0.0.0.0:443"].Kernel {
		t.Error("kernel sockets are not told apart")
	}
	// loopback (127.0.0.1:24567, 127.0.0.1:8443, ::1:53) and established
	// connections are not listeners from outside
}
