// Package app holds product wide constants.
package app

// Name is the product name shown to users.
const Name = "WG Client"

// Version is set at build time with -ldflags "-X .../internal/app.Version=1.2.3".
var Version = "0.0.0-dev"

// ServiceName is the Windows service name.
const ServiceName = "WGClientService"

// PipeName is the named pipe the service listens on.
const PipeName = `\\.\pipe\WGClient\service`

// ReleasesAPI lists published releases (used for update checks).
const ReleasesAPI = "https://api.github.com/repos/rgoogoonani/wg-client/releases"

// ReleaseTagPrefix selects Windows releases among the shared releases.
const ReleaseTagPrefix = "windows-v"
