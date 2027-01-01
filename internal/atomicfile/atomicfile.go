// Package atomicfile writes files so that readers see either the old contents or the new, never half of either.
package atomicfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// tempPattern names the temporary files written beside their targets.
const tempPattern = ".tmp-*"

// Write writes data to a temporary file beside path and renames it into place with perm.
func Write(path string, data []byte, perm os.FileMode) error {
	return WriteFunc(path, perm, func(f *os.File) error {
		if _, err := f.Write(data); err != nil {
			return fmt.Errorf("writing %s: %w", path, err)
		}

		return nil
	})
}

// WriteFunc has write fill a temporary file beside path, which it may also read back, then renames it into place with perm; if write fails, path is left as it was and write's error is returned.
func WriteFunc(path string, perm os.FileMode, write func(f *os.File) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), tempPattern)
	if err != nil {
		return err
	}

	defer os.Remove(tmp.Name())

	if err := write(tmp); err != nil {
		tmp.Close()

		return err
	}

	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()

		return err
	}

	// Without a sync, a power cut soon after the rename can leave an empty file, as renameio guards against.
	if err := tmp.Sync(); err != nil {
		tmp.Close()

		return err
	}

	if err := tmp.Close(); err != nil {
		return err
	}

	return os.Rename(tmp.Name(), path)
}

// RemoveTemps removes the temporary files in dir that a crash or power cut left behind, which nothing else would remove; only call it while nothing writes to dir.
func RemoveTemps(dir string) error {
	temps, err := filepath.Glob(filepath.Join(dir, tempPattern))
	if err != nil {
		return err
	}

	var errs []error
	for _, temp := range temps {
		errs = append(errs, os.Remove(temp))
	}

	return errors.Join(errs...)
}
