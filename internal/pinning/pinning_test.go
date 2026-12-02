package pinning

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/technoamaniac/silencio/internal/db"
)

var (
	phone  = netip.MustParseAddr("192.168.1.20")
	laptop = netip.MustParseAddr("192.168.1.30")
)

// newLearner opens the database at path, so two learners on one path model a restart.
func newLearner(t *testing.T, path string) *Learner {
	t.Helper()
	conn, err := db.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() })

	l, err := New(t.Context(), Config{DB: conn, LegacyFile: filepath.Join(filepath.Dir(path), "pinned.json"), Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}

	return l
}

// trustRoot makes client accept silencio's certificate for enough other hosts that its failures count.
func trustRoot(l *Learner, client netip.Addr) {
	for _, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		l.HandshakeSucceeded(client, host)
	}
}

func TestLearnsAfterRepeatedFailuresFromATrustingClient(t *testing.T) {
	l := newLearner(t, filepath.Join(t.TempDir(), "silencio.db"))
	trustRoot(l, phone)

	l.HandshakeFailed(phone, "pinned.example.com")
	if l.ShouldPassThrough(phone, "pinned.example.com") {
		t.Fatal("passed through after one failure, want two")
	}

	l.HandshakeFailed(phone, "pinned.example.com")
	if !l.ShouldPassThrough(phone, "pinned.example.com") {
		t.Error("not passed through after two failures from a client that trusts the root")
	}

	if l.ShouldPassThrough(laptop, "pinned.example.com") {
		t.Error("another client was passed through, want learning per client")
	}
}

func TestDoesNotLearn(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(l *Learner)
		host    string
	}{
		{name: "before the client trusts the root", prepare: func(*Learner) {}, host: "pinned.example.com"},
		{name: "a host the client once accepted", prepare: func(l *Learner) {
			trustRoot(l, phone)
			l.HandshakeSucceeded(phone, "flaky.example.com")
		}, host: "flaky.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := newLearner(t, filepath.Join(t.TempDir(), "silencio.db"))
			tt.prepare(l)
			for range 5 {
				l.HandshakeFailed(phone, tt.host)
			}

			if l.ShouldPassThrough(phone, tt.host) {
				t.Errorf("learned %s, want it never learned", tt.host)
			}
		})
	}
}

func TestLearnedHostsSurviveRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "silencio.db")
	l := newLearner(t, file)
	trustRoot(l, phone)
	l.HandshakeFailed(phone, "pinned.example.com")
	l.HandshakeFailed(phone, "pinned.example.com")

	restarted := newLearner(t, file)
	if !restarted.ShouldPassThrough(phone, "pinned.example.com") {
		t.Error("learned host forgotten after restart")
	}

	if got := restarted.Pinned()[phone]; !slices.Equal(got, []string{"pinned.example.com"}) {
		t.Errorf("Pinned()[phone] = %v, want [pinned.example.com]", got)
	}

	if err := restarted.Forget(phone, "pinned.example.com"); err != nil {
		t.Fatal(err)
	}

	if newLearner(t, file).ShouldPassThrough(phone, "pinned.example.com") {
		t.Error("forgotten host still passed through after restart")
	}
}

func TestImportsTheOldJSONFileOnce(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "pinned.json")
	if err := os.WriteFile(legacy, []byte(`{"clients": {"192.168.1.20": ["pinned.example.com"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	l := newLearner(t, filepath.Join(dir, "silencio.db"))
	if !l.ShouldPassThrough(phone, "pinned.example.com") {
		t.Error("host from the old file was not imported")
	}

	if _, err := os.Stat(legacy); err == nil {
		t.Error("old file still in place, want it renamed so it isn't imported again")
	}
}

func TestIPv4MappedAddressesAreTheSameClient(t *testing.T) {
	l := newLearner(t, filepath.Join(t.TempDir(), "silencio.db"))
	mapped := netip.AddrFrom16(phone.As16())
	trustRoot(l, mapped)
	l.HandshakeFailed(phone, "pinned.example.com")
	l.HandshakeFailed(mapped, "pinned.example.com")

	if !l.ShouldPassThrough(phone, "pinned.example.com") {
		t.Error("IPv4 and IPv4-mapped IPv6 addresses were treated as different clients")
	}
}
