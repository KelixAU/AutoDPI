package logx

import (
	"os"

	"github.com/Shuushi0/AutoDPI/internal/sysx"
)

func openAppend(path string) (*os.File, error) { return sysx.OpenAppend(path) }

// Private does nothing on Windows: the log lives in the service's folder,
// which only SYSTEM and Administrators can read (sysx.SecureDir).
func Private(string) {}
