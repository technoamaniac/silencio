package source

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/technoamaniac/silencio/internal/ruleset"
)

// Validate loads the rulesets at paths, each a file or a directory of *.txt files, with loader, writes each problem and a summary to out, and fails if there was any problem, as nginx -t and caddy validate check a configuration without serving it.
func Validate(out io.Writer, loader *ruleset.Loader, paths ...string) error {
	var files, rules, problems int
	for _, path := range paths {
		found, err := filesAt(path)
		if err != nil {
			fmt.Fprintln(out, err)
			problems++

			continue
		}

		for _, file := range found {
			files++
			rs, err := loader.LoadFile(file)
			if err != nil {
				fmt.Fprintln(out, err)
				problems++

				continue
			}

			rules += len(rs.Rules)
			for _, skipped := range rs.Skipped {
				fmt.Fprintf(out, "%s: line %d %q: skipped: %s\n", file, skipped.Line, skipped.Text, skipped.Reason)
			}

			if more := rs.SkippedCount - len(rs.Skipped); more > 0 {
				fmt.Fprintf(out, "%s: %s more skipped\n", file, count(more, "line"))
			}

			problems += rs.SkippedCount
		}
	}

	fmt.Fprintf(out, "%s, %s, %s\n", count(files, "file"), count(rules, "rule"), count(problems, "problem"))
	if problems > 0 {
		return errors.New("rulesets have problems")
	}

	return nil
}

// filesAt returns path if it is a file, or the *.txt files in it if it is a directory, which may have none, as silencio serves without local rulesets.
func filesAt(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}

	if !info.IsDir() {
		return []string{path}, nil
	}

	return rulesetFiles(path)
}

// count is n and noun, plural unless n is 1.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}

	return fmt.Sprintf("%d %ss", n, noun)
}
