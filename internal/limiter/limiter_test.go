package limiter

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/limits"
)

func TestAllow(t *testing.T) {
	phone, laptop := netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("192.168.1.21")
	tests := []struct {
		name  string
		steps func(l *Limiter, clock *time.Time) []bool
		want  []bool
	}{
		{"a burst, then refused", func(l *Limiter, _ *time.Time) []bool {
			return []bool{l.Allow(phone), l.Allow(phone), l.Allow(phone), l.Allow(phone), l.Allow(phone)}
		}, []bool{true, true, true, true, false}},
		{"another client is not affected", func(l *Limiter, _ *time.Time) []bool {
			for range 4 {
				l.Allow(phone)
			}

			return []bool{l.Allow(phone), l.Allow(laptop)}
		}, []bool{false, true}},
		{"refills with time", func(l *Limiter, clock *time.Time) []bool {
			for range 4 {
				l.Allow(phone)
			}

			*clock = clock.Add(500 * time.Millisecond)

			return []bool{l.Allow(phone), l.Allow(phone)}
		}, []bool{true, false}},
		{"each IPv6 address is its own client, as a home network gives every device the same /64", func(l *Limiter, _ *time.Time) []bool {
			for range 4 {
				l.Allow(netip.MustParseAddr("fd00:1:2:3::1"))
			}

			return []bool{l.Allow(netip.MustParseAddr("fd00:1:2:3::1")), l.Allow(netip.MustParseAddr("fd00:1:2:3::2"))}
		}, []bool{false, true}},
		{"one IPv6 network is one client, when asked", func(l *Limiter, _ *time.Time) []bool {
			l = New(&Config{Rate: 2, Burst: 4, IPv6Bits: 64, Now: l.now})
			for i := range 4 {
				l.Allow(netip.MustParseAddr("fd00:1:2:3::" + string(rune('1'+i))))
			}

			return []bool{l.Allow(netip.MustParseAddr("fd00:1:2:3:aaaa::9")), l.Allow(netip.MustParseAddr("fd00:1:2:4::1"))}
		}, []bool{false, true}},
		{"an IPv4-mapped address is its IPv4 client", func(l *Limiter, _ *time.Time) []bool {
			for range 4 {
				l.Allow(phone)
			}

			return []bool{l.Allow(netip.MustParseAddr("::ffff:192.168.1.20"))}
		}, []bool{false}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
			l := New(&Config{Rate: 2, Burst: 4, Now: func() time.Time { return clock }})

			got := tt.steps(l, &clock)
			for i := range tt.want {
				if got[i] != tt.want[i] {
					t.Errorf("results = %v, want %v", got, tt.want)

					break
				}
			}
		})
	}
}

func TestNewWithoutARateAllowsEveryone(t *testing.T) {
	l := New(&Config{})
	for range 1000 {
		if !l.Allow(netip.MustParseAddr("192.168.1.20")) {
			t.Fatal("Allow() on a limiter made without a rate = false, want true")
		}
	}

	if n := l.count.Load(); n != 0 {
		t.Errorf("clients of a limiter without a rate = %d, want none kept", n)
	}
}

func TestPerSecond(t *testing.T) {
	for _, tt := range []struct {
		perSecond, wantAllowed int
	}{
		{0, 100}, // No limit.
		{1, 2},
		{5, 10},
	} {
		l := PerSecond(tt.perSecond)
		l.now = func() time.Time { return time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC) }
		allowed := 0
		for range 100 {
			if l.Allow(netip.MustParseAddr("192.168.1.20")) {
				allowed++
			}
		}

		if allowed != tt.wantAllowed {
			t.Errorf("PerSecond(%d) allowed %d requests at once, want %d", tt.perSecond, allowed, tt.wantAllowed)
		}
	}
}

func TestAllowForgetsIdleClientsWhenFull(t *testing.T) {
	clock := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	l := New(&Config{Rate: 1, Burst: 2, Now: func() time.Time { return clock }})

	for i := range limits.LimitedClients {
		l.Allow(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
	}

	// While every client is active, new ones share one allowance and the table doesn't grow.
	first, second := netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2")
	if got := []bool{l.Allow(first), l.Allow(first), l.Allow(second)}; !slices.Equal(got, []bool{true, true, false}) || l.count.Load() != limits.LimitedClients {
		t.Errorf("new clients while the table is full = %v with %d kept, want [true true false], sharing a burst of 2, with %d kept", got, l.count.Load(), limits.LimitedClients)
	}

	clock = clock.Add(2 * idleAfter)
	l.Allow(netip.MustParseAddr("192.168.1.20"))

	if n := l.count.Load(); n != 1 {
		t.Errorf("clients after the table filled and went quiet = %d, want 1", n)
	}
}

func TestForgetGivesAFullAllowanceAgain(t *testing.T) {
	phone := netip.MustParseAddr("192.168.1.20")
	l := New(&Config{Rate: 0.001, Burst: 2})
	l.Allow(phone)
	l.Allow(phone)

	if l.Allow(phone) {
		t.Fatal("Allow() after the burst = true, want false")
	}

	l.Forget(phone)

	if !l.Allow(phone) {
		t.Error("Allow() after Forget() = false, want true")
	}

	New(&Config{}).Forget(phone) // A limiter without a rate has nothing to forget.
}
