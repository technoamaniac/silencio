package db

import (
	"path/filepath"
	"testing"
)

func TestOpenCreatesTheSchemaOnceAndKeepsData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "silencio.db")
	db, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := db.ExecContext(t.Context(), "INSERT INTO device_names VALUES ('10.0.0.2', 'Phone')"); err != nil {
		t.Fatal(err)
	}

	db.Close()

	db, err = Open(t.Context(), path)
	if err != nil {
		t.Fatalf("reopening: %v", err)
	}

	defer db.Close()

	var name string
	if err := db.QueryRowContext(t.Context(), "SELECT name FROM device_names").Scan(&name); err != nil || name != "Phone" {
		t.Errorf("name after reopening = %q, %v, want Phone", name, err)
	}

	var version int
	if err := db.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&version); err != nil || version != 2 {
		t.Errorf("user_version = %d, %v, want 2, one per migration", version, err)
	}
}
