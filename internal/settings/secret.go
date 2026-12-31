// Package settings lets Compose mount secrets without placing them in container arguments.
package settings

import (
	"fmt"
	"os"
	"strings"
)

// Secret accepts either NAME or a single line mounted at NAME_FILE.
func Secret(name string) (string, error) {
	file := os.Getenv(name + "_FILE")
	value := os.Getenv(name)
	if file == "" {
		return value, nil
	}
	if value != "" {
		return "", fmt.Errorf("set only one of %s and %s_FILE", name, name)
	}
	data, err := os.ReadFile(file)
	value = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if err != nil || value == "" || strings.ContainsAny(value, "\r\n\x00") {
		return "", fmt.Errorf("invalid %s_FILE", name)
	}
	return value, nil
}
