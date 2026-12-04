package auth

import (
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/models"
)

func TestUserCaller(t *testing.T) {
	if got := NewUserCaller(models.User{ID: "user-1", Username: "sam"}).GetSubject(); got != "sam" {
		t.Errorf("GetSubject() = %q, want sam, the username, not the ID", got)
	}

	for _, admin := range []bool{true, false} {
		if got := NewUserCaller(models.User{Username: "sam", Admin: admin}).IsAdmin(); got != admin {
			t.Errorf("NewUserCaller(Admin: %v).IsAdmin() = %v", admin, got)
		}
	}
}

var phone = netip.MustParseAddr("192.168.1.20")

// newTestAuthenticator returns UserAuthenticator on a new database that holds the admin, on a clock the test sets.
func newTestAuthenticator(t *testing.T, clock *time.Time) *UserAuthenticator {
	t.Helper()

	conn := openDB(t, filepath.Join(t.TempDir(), "silencio.db"))
	saveAdmin(t, conn)

	return newUserAuthenticator(conn, func() time.Time { return *clock })
}

// attempt is the admin's sign-in with password from phone.
func attempt(password string) *AuthenticateInput {
	return &AuthenticateInput{Username: "admin", Password: password, Client: phone}
}

func TestUserAuthenticatorAuthenticate(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		input     *AuthenticateInput
		want      fault.Kind // 0 for success.
		wantDecoy bool       // Whether the decoy's password was checked, so the answer took as long as for a real user.
	}{
		{"right password", attempt(secret), 0, false},
		{"the name in another case", &AuthenticateInput{Username: "ADMIN", Password: secret, Client: phone}, 0, false},
		{"wrong password", attempt("wrong"), fault.Unauthorized, false},
		{"empty password", attempt(""), fault.Unauthorized, false},
		{"no such user", &AuthenticateInput{Username: "sam", Password: secret, Client: phone}, fault.Unauthorized, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestAuthenticator(t, &clock)
			decoy := p.decoy
			checked := false
			p.decoy = func() *models.User {
				checked = true

				return decoy()
			}

			caller, err := p.Authenticate(t.Context(), tt.input)
			if (tt.want == 0) != (err == nil) || (err != nil && fault.KindOf(err) != tt.want) {
				t.Fatalf("Authenticate(%+v) = %v, %v, want kind %v", tt.input, caller, err, tt.want)
			}

			if checked != tt.wantDecoy {
				t.Errorf("Authenticate(%+v) checked the decoy = %v, want %v", tt.input, checked, tt.wantDecoy)
			}

			if tt.want == 0 && (!caller.IsAdmin() || caller.GetSubject() == "") {
				t.Errorf("Authenticate(%+v) caller = %+v, want the admin with an ID", tt.input, caller)
			}
		})
	}
}

func TestUserAuthenticatorAreRateLimited(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	p := newTestAuthenticator(t, &clock)

	for range FailureLimit {
		p.Authenticate(t.Context(), attempt("wrong"))
	}

	if _, err := p.Authenticate(t.Context(), attempt(secret)); fault.KindOf(err) != fault.Limited {
		t.Errorf("Authenticate after %d wrong guesses = %v, want a limited error", FailureLimit, err)
	}

	other := netip.MustParseAddr("192.168.1.21")
	if _, err := p.Authenticate(t.Context(), &AuthenticateInput{Username: "admin", Password: secret, Client: other}); err != nil {
		t.Errorf("Authenticate from another address = %v, want success", err)
	}

	clock = clock.Add(FailureWindow)

	if _, err := p.Authenticate(t.Context(), attempt(secret)); err != nil {
		t.Errorf("Authenticate a minute later = %v, want success", err)
	}
}

func TestUserAuthenticatorConcurrentGuessesShareTheLimit(t *testing.T) {
	clock := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	p := newTestAuthenticator(t, &clock)

	var wg sync.WaitGroup
	var checked atomic.Int32
	for range 5 * FailureLimit {
		wg.Go(func() {
			if _, err := p.Authenticate(t.Context(), attempt("wrong")); fault.KindOf(err) != fault.Limited {
				checked.Add(1)
			}
		})
	}

	wg.Wait()

	if got := checked.Load(); got != FailureLimit {
		t.Errorf("concurrent wrong guesses checked = %d, want %d", got, FailureLimit)
	}
}
