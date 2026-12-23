// Package app holds product wide constants.
package app

// Name is the product name shown to users.
const Name = "Green Ping Client"

// LegacyName is the name of the first beta (WG Client): its data folder is
// taken over and its service removed on upgrade.
const LegacyName = "WG Client"

// Version is set at build time with -ldflags "-X .../internal/app.Version=1.2.3".
var Version = "0.0.0-dev"

// ServiceName is the Windows service name.
const ServiceName = "GreenPingClient"

// LegacyServiceName is the first beta's service.
const LegacyServiceName = "WGClientService"

// PipeName is the named pipe the service listens on.
const PipeName = `\\.\pipe\GreenPingClient\service`

// ReleasesAPI lists published releases (used for update checks).
const ReleasesAPI = "https://api.github.com/repos/rgoogoonani/wg-client/releases"

// ReleasesPage shows them; its feed and files are used as well.
const ReleasesPage = "https://github.com/rgoogoonani/wg-client/releases"

// ReleaseTagPrefix selects Windows releases among the shared releases.
const ReleaseTagPrefix = "windows-v"
