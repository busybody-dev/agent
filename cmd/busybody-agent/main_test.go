package main

import (
	"os"
	"testing"
)

func TestMainReturnsTheExitCode(t *testing.T) {
	args := os.Args
	defer func() { os.Args, exit = args, os.Exit }()
	os.Args = []string{"busybody-agent", "--what"}
	code := -1
	exit = func(c int) { code = c }
	main()
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
}
