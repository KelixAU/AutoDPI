package ech

import (
	"errors"
	"os/exec"
	"runtime"
)

// Trust makes the certificate trusted for this Mac's users, and Untrust takes
// it away again.
//
// Both are called by the service, which is root: macOS usually lets root
// change the system trust settings without a prompt, which is what lets the
// switch be turned on and off without an administrator password. It does not
// always: a service with no session of its own can be refused, so Trust says
// whether the certificate really is in the keychain afterwards, and the caller
// turns the switch back off when it is not. Only the certificate this engine
// made is ever touched.
func Trust(caPath string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	if err := exec.Command("/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot",
		"-k", "/Library/Keychains/System.keychain", caPath).Run(); err != nil {
		return err
	}
	if !trusted() {
		return errors.New("the trust setting did not take")
	}
	return nil
}

// trusted reports whether our certificate is in the system keychain.
func trusted() bool {
	out, err := exec.Command("/usr/bin/security", "find-certificate", "-a", "-c", "AutoDPI ECH CA",
		"/Library/Keychains/System.keychain").Output()
	return err == nil && len(out) > 0
}

// Trusted is trusted, for the status the apps read.
func Trusted() bool {
	if runtime.GOOS != "darwin" {
		return true
	}
	return trusted()
}

// Untrust removes the trust Trust added. A certificate that is not there is
// not an error: the switch can be turned off on a Mac that never trusted it.
func Untrust(caPath string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	return exec.Command("/usr/bin/security", "remove-trusted-cert", "-d", caPath).Run()
}
