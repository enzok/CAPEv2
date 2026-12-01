//go:build !windows

package main

import (
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// defaultFileMode is 0666 minus the umask, read once at startup: syscall.Umask
// is process-wide, so toggling it per request would race with other file creates.
var defaultFileMode = func() os.FileMode {
	m := syscall.Umask(0)
	syscall.Umask(m)
	return 0o666 &^ os.FileMode(m)
}()

// setDefaultFileMode gives a renamed spill file (created 0600) the mode a newly
// created file would get, like agent.py's _SpilledTempFile.move_to.
func setDefaultFileMode(path string) {
	os.Chmod(path, defaultFileMode)
}

func IsAdmin() bool {
	return false // Simplification for non-windows or non-root
}

func ApplyMkdtempPermissions(path string) {
	// No-op for unix usually, or chmod
}

func shellCommand(command string) *exec.Cmd {
	return exec.Command("/bin/sh", "-c", command)
}

func findPython() (string, error) {
	if pythonPath != "" {
		return pythonPath, nil
	}
	if p, err := exec.LookPath("python3"); err == nil {
		return p, nil
	}
	return exec.LookPath("python")
}

func HandleMutexPlatform(w http.ResponseWriter, r *agentRequest) {
	jsonError(w, 400, "mutex feature not supported on "+runtime.GOOS)
}
