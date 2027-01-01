package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteReplacesWithPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	for _, content := range []string{"old", "new"} {
		if err := Write(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if string(got) != "new" || info.Mode().Perm() != 0o600 {
		t.Errorf("file = %q with %o, want \"new\" with 600", got, info.Mode().Perm())
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 1 {
		t.Errorf("directory holds %d entries, want only the file, no leftover temporaries", len(entries))
	}
}

func TestWriteFunc(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "list.txt")
	if err := Write(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	failed := errors.New("download cut short")
	err := WriteFunc(path, 0o644, func(f *os.File) error {
		if _, err := f.WriteString("half of the n"); err != nil {
			return err
		}

		return failed
	})
	if !errors.Is(err, failed) {
		t.Errorf("WriteFunc() = %v, want the write's error", err)
	}

	entries, _ := os.ReadDir(dir)
	if got, _ := os.ReadFile(path); string(got) != "old" || len(entries) != 1 {
		t.Errorf("after a failed WriteFunc: file = %q and %d entries, want \"old\" and no leftover temporaries", got, len(entries))
	}
}

func TestRemoveTemps(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{".tmp-123", ".tmp-456", "list.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if err := RemoveTemps(dir); err != nil {
		t.Fatal(err)
	}

	if entries, _ := os.ReadDir(dir); len(entries) != 1 || entries[0].Name() != "list.txt" {
		t.Errorf("after RemoveTemps() the directory holds %v, want only list.txt", entries)
	}
}
