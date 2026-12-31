package models

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/technoamaniac/silencio/internal/fault"
)

var usernamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

const (
	// MinPassword is the shortest password, in characters.
	MinPassword = 12

	// MaxPassword is the longest password, in characters, so a sign-in cannot make the server hash a huge one.
	MaxPassword = 128

	// MinPasswordClasses is how many of lower case, upper case, digits and other characters a password must mix.
	MinPasswordClasses = 3

	hashScheme = "pbkdf2-sha256"
	iterations = 600_000 // OWASP's figure for PBKDF2-HMAC-SHA256.
	saltBytes  = 16
	keyBytes   = 32
)

// User is someone who can sign in, known by ID; PasswordHash is "scheme$iterations$salt$key" as SetPassword makes it, and Admin may do everything.
type User struct {
	ID           string
	Username     string
	PasswordHash string
	Admin        bool
}

// Validate returns a fault.Invalid error unless the user has an ID, the username is 1 to 64 letters, digits, dots, underscores or hyphens starting with a letter or digit, and any password hash is well formed.
func (u *User) Validate() error {
	if u.ID == "" {
		return fault.Errorf(fault.Invalid, "user needs an id")
	}

	if !usernamePattern.MatchString(u.Username) {
		return fault.Errorf(fault.Invalid, "username %q must be 1 to 64 letters, digits, dots, underscores or hyphens, starting with a letter or digit", u.Username)
	}

	if u.PasswordHash != "" {
		if _, _, _, err := parseHash(u.PasswordHash); err != nil {
			return err
		}
	}

	return nil
}

// SetPassword keeps a salted, slow hash of password, or returns a fault.Invalid error if it is shorter than MinPassword or longer than MaxPassword characters or mixes fewer than MinPasswordClasses kinds of them.
func (u *User) SetPassword(password string) error {
	if n := utf8.RuneCountInString(password); n < MinPassword || n > MaxPassword {
		return fault.Errorf(fault.Invalid, "password must have %d to %d characters, not %d", MinPassword, MaxPassword, n)
	}

	if classes := countClasses(password); classes < MinPasswordClasses {
		return fault.Errorf(fault.Invalid, "password must mix at least %d of lower case, upper case, digits and other characters, not %d", MinPasswordClasses, classes)
	}

	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("making a salt: %w", err)
	}

	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, keyBytes)
	if err != nil {
		return fmt.Errorf("hashing the password: %w", err)
	}

	enc := base64.RawStdEncoding
	u.PasswordHash = strings.Join([]string{hashScheme, strconv.Itoa(iterations), enc.EncodeToString(salt), enc.EncodeToString(key)}, "$")

	return nil
}

// IsPasswordValid reports whether password is the one SetPassword was given; a user with no password has none, and nothing longer than MaxPassword is.
func (u *User) IsPasswordValid(password string) bool {
	if utf8.RuneCountInString(password) > MaxPassword {
		return false
	}

	count, salt, want, err := parseHash(u.PasswordHash)
	if err != nil {
		return false
	}

	key, err := pbkdf2.Key(sha256.New, password, salt, count, len(want))

	return err == nil && subtle.ConstantTimeCompare(key, want) == 1
}

// parseHash splits hash into its iteration count, salt and key, refusing any shape SetPassword doesn't make, which could be weaker or take longer to check than the decoy.
func parseHash(hash string) (count int, salt, key []byte, err error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != hashScheme {
		return 0, nil, nil, fault.Errorf(fault.Invalid, "password hash is not a %s hash", hashScheme)
	}

	enc := base64.RawStdEncoding
	count, countErr := strconv.Atoi(parts[1])
	salt, saltErr := enc.DecodeString(parts[2])
	key, keyErr := enc.DecodeString(parts[3])
	if countErr != nil || saltErr != nil || keyErr != nil {
		return 0, nil, nil, fault.Errorf(fault.Invalid, "password hash is malformed")
	}

	if count != iterations || len(salt) != saltBytes || len(key) != keyBytes {
		return 0, nil, nil, fault.Errorf(fault.Invalid, "password hash must have %d iterations, a %d-byte salt and a %d-byte key", iterations, saltBytes, keyBytes)
	}

	return count, salt, key, nil
}

// countClasses returns how many of lower case, upper case, digits and other characters password has.
func countClasses(password string) int {
	var lower, upper, digit, other bool
	for _, r := range password {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}

	count := 0
	for _, has := range []bool{lower, upper, digit, other} {
		if has {
			count++
		}
	}

	return count
}
