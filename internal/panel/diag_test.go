package panel

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lxstVxnteezy/awg-panel/internal/awg"
	"github.com/lxstVxnteezy/awg-panel/internal/gen"
	"github.com/lxstVxnteezy/awg-panel/internal/store"
)

func TestDiagnoseStages(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := func(sec int) time.Time { return now.Add(time.Duration(sec) * time.Second) }
	keys := gen.NewKeyPair()
	client := store.Client{ID: 1, Name: "phone", Keys: keys, Enabled: true, Endpoint: "198.51.100.7:40000"}
	ip := netip.MustParseAddr("198.51.100.7")

	diag := func(pd *awg.PeerDiag, srcs ...awg.SourceStat) *awg.Diag {
		d := &awg.Diag{At: now, Peers: map[string]awg.PeerDiag{}, Sources: srcs}
		if pd != nil {
			pd.Endpoint = "198.51.100.7:40000"
			d.Peers[keys.Public] = *pd
		}
		return d
	}
	// history: a session from -600 s that moved data until -300 s
	history := []store.Sample{
		{At: at(-700), Rx: 1000, Tx: 2000, Inits: 1},
		{At: at(-590), Rx: 5000, Tx: 30000, Inits: 2, SessionStart: at(-600), LastTransport: at(-590)},
		{At: at(-300), Rx: 9000, Tx: 70000, Inits: 2, SessionStart: at(-600), LastTransport: at(-300)},
		{At: at(-100), Rx: 9000, Tx: 70000, Inits: 10, LastTransport: at(-300)},
	}

	cases := []struct {
		name    string
		c       store.Client
		d       *awg.Diag
		samples []store.Sample
		want    string
		mention string
	}{
		{"healthy", client, diag(&awg.PeerDiag{Inits: 3, LastInit: at(-60), Responses: 3, LastTransport: at(-10), SessionStart: at(-59)}), nil, "ok", ""},
		{"disabled", store.Client{Enabled: false}, nil, nil, "disabled", ""},
		{"official core", client, nil, nil, "basic", "форка"},
		{"responses lost", client, diag(&awg.PeerDiag{Inits: 12, LastInit: at(-3), Responses: 12}), nil, "no-confirm", "обратное"},
		{"stalled after volume", client, diag(&awg.PeerDiag{Inits: 14, LastInit: at(-4), Responses: 14, LastTransport: at(-300)}), history, "stalled", "получено 7.8 КБ, отправлено 66.4 КБ"},
		{"outdated keys", client, diag(&awg.PeerDiag{Inits: 2, LastInit: at(-3000), LastTransport: at(-3000)},
			awg.SourceStat{IP: ip, Invalid: 6, Unknown: 20, Last: at(-5)}), nil, "wrong-keys", "Перевыпустить"},
		{"stale session", client, diag(&awg.PeerDiag{Inits: 2, LastInit: at(-3000), LastTransport: at(-3000)},
			awg.SourceStat{IP: ip, Stale: 30, Unknown: 2, Last: at(-2)}), nil, "stale-session", "перевыпуска"},
		{"outdated obfuscation", client, diag(&awg.PeerDiag{Inits: 2, LastInit: at(-3000), LastTransport: at(-3000)},
			awg.SourceStat{IP: ip, Unknown: 40, Last: at(-5)}), nil, "foreign-params", "Обновить маскировку"},
		{"nothing arrives", client, diag(&awg.PeerDiag{Inits: 2, LastInit: at(-900), LastTransport: at(-600)}), nil, "silent", "10 мин"},
		{"never connected", client, diag(nil), nil, "never", ""},
		// junk from the client's IP right after a working session does not
		// turn a healthy client into "foreign params"
		{"healthy with junk", client, diag(&awg.PeerDiag{Inits: 3, LastInit: at(-60), Responses: 3, LastTransport: at(-10)},
			awg.SourceStat{IP: ip, Unknown: 9, Last: at(-60)}), nil, "ok", ""},
	}
	for _, tc := range cases {
		st := Diagnose(tc.c, tc.d, tc.samples, now)
		if st.Code != tc.want {
			t.Errorf("%s: stage %q (%s), want %q", tc.name, st.Code, st.Title, tc.want)
			continue
		}
		text := st.Title + " " + st.Detail + " " + strings.Join(st.Evidence, " ")
		if tc.mention != "" && !strings.Contains(text, tc.mention) {
			t.Errorf("%s: %q not in %q", tc.name, tc.mention, text)
		}
	}
}

func TestForeignSourcesSkipHealthyClients(t *testing.T) {
	now := time.Now()
	keys := gen.NewKeyPair()
	clients := []store.Client{{Keys: keys, Enabled: true}}
	d := &awg.Diag{Peers: map[string]awg.PeerDiag{
		keys.Public: {LastTransport: now.Add(-10 * time.Second), Endpoint: "198.51.100.7:1"},
	}, Sources: []awg.SourceStat{
		{IP: netip.MustParseAddr("198.51.100.7"), Unknown: 9, Last: now}, // the client's own junk
		{IP: netip.MustParseAddr("203.0.113.9"), Invalid: 3, Last: now},  // outdated config
		{IP: netip.MustParseAddr("192.0.2.1"), Unknown: 1, Last: now.Add(-time.Hour)},
	}}
	got := ForeignSources(clients, d, now)
	if len(got) != 1 || got[0].IP.String() != "203.0.113.9" || !strings.Contains(got[0].Kind, "старым конфигом") {
		t.Fatalf("%+v", got)
	}

	// an outdated device behind the same NAT as a working client is shown
	d.Sources[0].Invalid = 4
	got = ForeignSources(clients, d, now)
	if len(got) != 2 || !strings.Contains(got[0].Kind+got[1].Kind, "тем же NAT") {
		t.Fatalf("same-NAT device hidden: %+v", got)
	}
}

func TestNeverConnectedMentionsUnknownKeys(t *testing.T) {
	now := time.Now()
	c := store.Client{Keys: gen.NewKeyPair(), Enabled: true}
	d := &awg.Diag{Peers: map[string]awg.PeerDiag{}, Sources: []awg.SourceStat{
		{IP: netip.MustParseAddr("203.0.113.9"), Invalid: 3, Last: now.Add(-5 * time.Second)},
	}}
	st := Diagnose(c, d, nil, now)
	if st.Code != "never" || !strings.Contains(strings.Join(st.Evidence, " "), "203.0.113.9") {
		t.Fatalf("%+v", st)
	}
}

func TestReportHidesAddressesAndKeys(t *testing.T) {
	keys := gen.NewKeyPair()
	c := store.Client{Keys: keys, Enabled: true, PSK: "secret-psk"}
	st := Stage{Title: "x", Evidence: []string{"последний адрес клиента: 198.51.100.7"}}
	r := Report(c, st, "amneziawg-go (форк)", store.Server{ListenPort: 443, MTU: 1280}, nil, time.Now())
	if strings.Contains(r, "198.51.100.7") || !strings.Contains(r, "198.51.x.x") {
		t.Fatalf("address not masked:\n%s", r)
	}
	if strings.Contains(r, keys.Private) || strings.Contains(r, keys.Public) || strings.Contains(r, "secret-psk") {
		t.Fatal("report leaks keys")
	}
}
