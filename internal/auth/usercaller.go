package auth

import "github.com/technoamaniac/silencio/internal/models"

// UserCaller is a signed-in user making a request.
type UserCaller struct {
	user models.User
}

// NewUserCaller returns the Caller for user.
func NewUserCaller(user models.User) *UserCaller {
	return &UserCaller{user: user}
}

// IsAdmin reports whether the user may do everything.
func (c *UserCaller) IsAdmin() bool {
	return c.user.Admin
}
