package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"

	"github.com/rgoogoonani/wg-client-windows/internal/ipc"
	"github.com/rgoogoonani/wg-client-windows/internal/service"
	"github.com/rgoogoonani/wg-client-windows/internal/store"
	"github.com/rgoogoonani/wg-client-windows/internal/tunnel/awg"
)

// DevSocket is where the development service listens on non-Windows
// systems (the UI's browser dev server proxies to it).
func DevSocket(dir string) string { return filepath.Join(dir, "wgclient.sock") }

// runDevService runs the service core in the foreground with the user
// space driver and no encryption of stored secrets. It is meant for UI
// development and tests only.
func runDevService(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	core, err := service.New(service.Options{DataDir: dir, Protector: store.NopProtector{}, Driver: &awg.NetDriver{}})
	if err != nil {
		return err
	}
	core.Start()
	defer core.Stop()
	addr := DevSocket(dir)
	if runtime.GOOS == "windows" {
		addr = `\\.\pipe\WGClient\dev`
	}
	ln, err := ipc.Listen(addr)
	if err != nil {
		return err
	}
	fmt.Println("development service listening on", addr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return ipc.Serve(ctx, ln, core, core.Bus)
}
