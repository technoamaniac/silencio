package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/technoamaniac/silencio/internal/models"
)

func TestHashPassword(t *testing.T) {
	tests := []struct {
		name, input string
		path        string // When set, read instead of input.
		ok          bool
	}{
		{name: "line", input: "Correct-Horse-9\n", ok: true},
		{name: "line ending in CRLF", input: "Correct-Horse-9\r\n", ok: true},
		{name: "no newline", input: "Correct-Horse-9", ok: true},
		{name: "first of two lines", input: "Correct-Horse-9\nSomething-Else-1\n", ok: true},
		{name: "weak password", input: "short\n"},
		{name: "nothing", input: ""},
		{name: "character device, as a terminal is", path: os.DevNull},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := tt.path
			if path == "" {
				path = filepath.Join(t.TempDir(), "password")
				if err := os.WriteFile(path, []byte(tt.input), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			in, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}

			defer in.Close()

			var out bytes.Buffer
			err = hashPassword(in, &out)
			if !tt.ok {
				if err == nil || out.Len() != 0 {
					t.Errorf("hashPassword(%q) printed %q, %v, want an error and nothing", tt.name, out.String(), err)
				}

				return
			}

			admin := models.User{ID: "admin", Username: "admin", PasswordHash: strings.TrimSuffix(out.String(), "\n")}
			if err != nil || admin.Validate() != nil || !admin.IsPasswordValid("Correct-Horse-9") {
				t.Errorf("hashPassword(%q) printed %q, %v, want a valid hash of Correct-Horse-9", tt.name, out.String(), err)
			}
		})
	}
}
