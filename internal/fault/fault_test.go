package fault

import (
	"errors"
	"fmt"
	"testing"
)

func TestKindOf(t *testing.T) {
	cause := errors.New("no such row")

	tests := []struct {
		name string
		err  error
		want Kind
	}{
		{"classified", Errorf(NotFound, "reading device: %w", cause), NotFound},
		{"wrapped again", fmt.Errorf("serving: %w", Errorf(Conflict, "saving")), Conflict},
		{"unauthorized", Errorf(Unauthorized, "signing in"), Unauthorized},
		{"plain", cause, Internal},
		{"nil", nil, Internal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := KindOf(tt.err); got != tt.want {
				t.Errorf("KindOf(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestErrorfKeepsTheCause(t *testing.T) {
	cause := errors.New("no such row")
	err := Errorf(NotFound, "reading device: %w", cause)

	if !errors.Is(err, cause) {
		t.Errorf("errors.Is(%v, cause) = false, want true", err)
	}

	if got, want := err.Error(), "reading device: no such row"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}
