package settings

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecretSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	t.Setenv("KEY_FILE", path)
	t.Setenv("KEY", "")
	if _, err := Secret("KEY"); err == nil {
		t.Fatal("missing file")
	}
	for _, data := range []string{"", "\n", "two\nlines", "abc\r\n"} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		value, err := Secret("KEY")
		if data == "abc\r\n" {
			if err != nil || value != "abc" {
				t.Fatal(err)
			}
		} else if err == nil {
			t.Fatal("accepted invalid secret")
		}
	}
	t.Setenv("KEY", "explicit")
	if _, err := Secret("KEY"); err == nil {
		t.Fatal("ambiguous sources")
	}
}
