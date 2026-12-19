// Command wgclient is Green Ping Client: the desktop app (default), the background
// service (/service) and the service installer (/installservice,
// /uninstallservice) in one executable.
package main

import (
	"fmt"
	"os"

	"github.com/rgoogoonani/wg-client-windows/internal/app"
)

func main() {
	if len(os.Args) > 1 {
		if a := os.Args[1]; a != "/minimized" && a != "/service" && a != "--service" {
			attachConsole()
		}
		switch os.Args[1] {
		case "/service", "--service":
			exit(runService())
		case "/installservice", "--install-service":
			exit(installService())
		case "/uninstallservice", "--uninstall-service":
			exit(uninstallService())
		case "/version", "--version":
			fmt.Println(app.Name, app.Version)
			return
		case "--dev-service":
			// Development: run the service in the foreground (any OS).
			dir := "devdata"
			if len(os.Args) > 2 {
				dir = os.Args[2]
			}
			exit(runDevService(dir))
		case "--dev-ui":
			// Development: serve the UI to a browser, talking to --dev-service.
			dir, addr := "devdata", "127.0.0.1:34115"
			if len(os.Args) > 2 {
				dir = os.Args[2]
			}
			if len(os.Args) > 3 {
				addr = os.Args[3]
			}
			exit(runDevUI(dir, addr))
		}
	}
	exit(runUI())
}

func exit(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}
