package auth

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/technoamaniac/silencio/internal/db"
	"github.com/technoamaniac/silencio/internal/fault"
	"github.com/technoamaniac/silencio/internal/limiter"
	"github.com/technoamaniac/silencio/internal/models"
)

const (
	// FailureLimit is how many sign-in attempts one address may make at once, and how many it may make in FailureWindow.
	FailureLimit = 10

	// FailureWindow is how long an address needs to earn back FailureLimit attempts.
	FailureWindow = time.Minute
)

// AuthenticateInput is a sign-in attempt: the user and password given and the address they came from.
type AuthenticateInput struct {
	Username string
	Password string
	Client   netip.Addr
}

// UserCaller is a user making a request.
type UserCaller struct {
	user models.User
}

// NewUserCaller returns the Caller for user.
func NewUserCaller(user models.User) *UserCaller {
	return &UserCaller{user: user}
}

// GetSubject returns the username of the user.
func (c *UserCaller) GetSubject() string {
	return c.user.Username
}

// IsAdmin reports whether the user may do everything.
func (c *UserCaller) IsAdmin() bool {
	return c.user.Admin
}

// UserAuthenticator finds the user a username and password belong to and limits wrong guesses; it is safe for concurrent use.
type UserAuthenticator struct {
	db       *db.Client
	attempts *limiter.Limiter    // One attempt per call, so concurrent guesses can't slip past the limit; a right password clears it.
	decoy    func() *models.User // A user with a random password, hashed on first use.
}

// NewUserAuthenticator returns UserAuthenticator that check the users stored in dbClient.
func NewUserAuthenticator(dbClient *db.Client) *UserAuthenticator {
	return newUserAuthenticator(dbClient, time.Now)
}

func newUserAuthenticator(dbClient *db.Client, now func() time.Time) *UserAuthenticator {
	// A device can take any address in its /64, so the network is one client, or it could mint addresses for more guesses.
	attempts := limiter.New(&limiter.Config{Rate: FailureLimit / FailureWindow.Seconds(), Burst: FailureLimit, IPv6Bits: 64, Now: now})

	decoy := sync.OnceValue(func() *models.User {
		user := &models.User{}
		_ = user.SetPassword("Decoy-" + rand.Text()) // Mixes upper and lower case, digits and a symbol, so it always passes the rules.

		return user
	})

	return &UserAuthenticator{db: dbClient, attempts: attempts, decoy: decoy}
}

// Authenticate returns the Caller for the user if the password is theirs, or an unauthorized error; an address with too many wrong guesses is refused for a while.
func (p *UserAuthenticator) Authenticate(ctx context.Context, input *AuthenticateInput) (Caller, error) {
	if !p.attempts.Allow(input.Client) {
		return nil, fault.Errorf(fault.Limited, "too many wrong passwords: wait a minute and try again")
	}

	user, err := p.db.Users.GetUserByUsername(ctx, input.Username)
	if err != nil && fault.KindOf(err) != fault.NotFound {
		return nil, fmt.Errorf("finding the user: %w", err)
	}

	// An unknown user, or one without a password, is checked against the decoy, so a wrong username takes as long as a wrong password, as Django's ModelBackend does.
	if err != nil || user.PasswordHash == "" {
		p.decoy().IsPasswordValid(input.Password)

		return nil, fault.Errorf(fault.Unauthorized, "wrong username or password")
	}

	if !user.IsPasswordValid(input.Password) {
		return nil, fault.Errorf(fault.Unauthorized, "wrong username or password")
	}

	p.attempts.Forget(input.Client)

	return NewUserCaller(*user), nil
}
