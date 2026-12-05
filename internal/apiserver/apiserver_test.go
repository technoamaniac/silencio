package apiserver

import (
	"net"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/technoamaniac/silencio/internal/auth"
	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
)

func TestSaveAdmin(t *testing.T) {
	database, err := db.New(t.Context(), filepath.Join(t.TempDir(), "silencio.db"))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { database.Close() })

	for name, args := range map[string][2]string{"weak password": {"admin", "short"}, "no username": {"", "First-Password-1"}, "space in username": {"the admin", "First-Password-1"}} {
		if err := saveAdmin(t.Context(), database, args[0], args[1]); fault.KindOf(err) != fault.Invalid {
			t.Errorf("saveAdmin(%s) = %v, want an invalid error", name, err)
		}
	}

	if err := saveAdmin(t.Context(), database, "admin", "First-Password-1"); err != nil {
		t.Fatal(err)
	}

	first, _ := database.Users.GetUsers(t.Context())
	if len(first) != 1 || first[0].Username != "admin" || !first[0].Admin || !first[0].IsPasswordValid("First-Password-1") {
		t.Fatalf("users after the first saveAdmin = %+v, want one admin with that name and password", first)
	}

	sessions, authenticator := auth.NewUserSessionManager(database), auth.NewAuthenticator(database)
	caller, err := auth.NewUserAuthenticator(database).Authenticate(t.Context(), &auth.AuthenticateInput{Username: "admin", Password: "First-Password-1"})
	if err != nil {
		t.Fatal(err)
	}

	signedIn, err := sessions.CreateSession(t.Context(), caller)
	if err != nil {
		t.Fatal(err)
	}

	if err := saveAdmin(t.Context(), database, "boss", "First-Password-1"); err != nil {
		t.Fatal(err)
	}

	if _, err := authenticator.Authenticate(t.Context(), signedIn.AccessToken); err != nil {
		t.Errorf("GetCaller after renaming the admin = %v, want the session kept, since the password did not change", err)
	}

	if err := saveAdmin(t.Context(), database, "boss", "Second-Password-2"); err != nil {
		t.Fatal(err)
	}

	second, _ := database.Users.GetUsers(t.Context())
	if _, err := authenticator.Authenticate(t.Context(), signedIn.AccessToken); err == nil {
		t.Error("GetCaller after the password changed succeeded, want every session of the admin ended")
	}

	if len(second) != 1 || second[0].ID != first[0].ID || second[0].Username != "boss" || !second[0].IsPasswordValid("Second-Password-2") || second[0].IsPasswordValid("First-Password-1") {
		t.Errorf("users after changing both = %+v, want the same user, now named boss, with the new password only", second)
	}
}

func TestListenUDP(t *testing.T) {
	conns, err := listenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		for _, conn := range conns {
			conn.Close()
		}
	})

	want := 1
	if runtime.GOOS == "linux" {
		want = max(1, runtime.GOMAXPROCS(0)/2)
	}

	if len(conns) != want {
		t.Errorf("listenUDP opened %d sockets, want %d", len(conns), want)
	}

	port := conns[0].LocalAddr().(*net.UDPAddr).Port
	for _, conn := range conns {
		if got := conn.LocalAddr().(*net.UDPAddr).Port; got != port {
			t.Errorf("socket on port %d, want all on %d", got, port)
		}
	}
}
