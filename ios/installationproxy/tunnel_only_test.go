package installationproxy

import (
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/danielpaulus/go-ios/ios"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A device reached through its tunnel alone (over Wi-Fi) is in no usbmuxd
// device list: installation_proxy is its RSD shim service on the tunnel.
func TestNewUsesTheShimForATunnelOnlyDevice(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	asked := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		pre := make([]byte, 20) // go-ios's userspace-tunnel preamble: IPv6 address, port
		if _, err := io.ReadFull(c, pre); err != nil {
			return
		}
		asked <- int(binary.LittleEndian.Uint32(pre[16:]))
		prw := ios.NewPlistCodecReadWriter(c, c)
		var req map[string]any
		if err := prw.Read(&req); err != nil || req["Request"] != "RSDCheckin" {
			return
		}
		_ = prw.Write(map[string]any{"Request": "RSDCheckin"})
		_ = prw.Write(map[string]any{"Request": "StartService"})
		if err := prw.Read(&req); err != nil || req["Command"] != "Browse" {
			return
		}
		app := map[string]interface{}{"CFBundleIdentifier": "com.example.runner", "Path": "/private/var/containers/Bundle/Application/X/Runner.app"}
		_ = prw.Write(browseResponsePlist("BrowsingApplications", 0, 1, []map[string]interface{}{app}))
		_ = prw.Write(map[string]interface{}{"Status": "Complete"})
	}()
	agentPort := ln.Addr().(*net.TCPAddr).Port
	device := ios.DeviceEntry{
		Address:          "fd00::1",
		Rsd:              ios.RsdHandshakeResponse{Services: map[string]ios.RsdServiceEntry{serviceName + ".shim.remote": {Port: 61002}}},
		UserspaceTUN:     true,
		UserspaceTUNHost: "127.0.0.1",
		UserspaceTUNPort: agentPort,
	}

	conn, err := New(device)
	require.NoError(t, err)
	defer conn.Close()
	assert.Equal(t, 61002, <-asked)
	apps, err := conn.BrowseUserApps()
	require.NoError(t, err)
	require.Len(t, apps, 1)
	assert.Equal(t, "com.example.runner", apps[0].CFBundleIdentifier())
}
