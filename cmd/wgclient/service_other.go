//go:build !windows

package main

import "errors"

var errWindowsOnly = errors.New("this command is only available on Windows; use --dev-service for development")

func runService() error       { return errWindowsOnly }
func installService() error   { return errWindowsOnly }
func uninstallService() error { return errWindowsOnly }
