package ios

import (
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// shimAgent stands in for a userspace tunnel: it takes go-ios's 20-byte
// preamble (IPv6 address, little-endian port), answers RSDCheckin as a shim
// service does, and hands the connection to serve. ports gets each port asked
// for.
func shimAgent(t *testing.T, serve func(prw PlistCodecReadWriter)) (port int, ports <-chan int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	asked := make(chan int, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				pre := make([]byte, 20)
				if _, err := io.ReadFull(c, pre); err != nil {
					return
				}
				asked <- int(binary.LittleEndian.Uint32(pre[16:]))
				prw := NewPlistCodecReadWriter(c, c)
				var checkin map[string]any
				if err := prw.Read(&checkin); err != nil || checkin["Request"] != "RSDCheckin" {
					return
				}
				_ = prw.Write(map[string]any{"Request": "RSDCheckin"})
				_ = prw.Write(map[string]any{"Request": "StartService"})
				serve(prw)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, asked
}

func TestTunnelOnly(t *testing.T) {
	rsd := RsdHandshakeResponse{Services: map[string]RsdServiceEntry{}}
	assert.True(t, (&DeviceEntry{Rsd: rsd}).TunnelOnly(), "a device with RSD and no usbmuxd entry")
	assert.False(t, (&DeviceEntry{Rsd: rsd, DeviceID: 3}).TunnelOnly(), "a usbmuxd device with a tunnel")
	assert.False(t, (&DeviceEntry{DeviceID: 3}).TunnelOnly(), "a usbmuxd device without a tunnel")
}

// A device reached through its tunnel alone (over Wi-Fi) is in no usbmuxd
// device list: its iOS version comes from the tunnel's trusted lockdown
// service, not a usbmuxd lockdown session.
func TestGetProductVersionOfATunnelOnlyDevice(t *testing.T) {
	agentPort, asked := shimAgent(t, func(prw PlistCodecReadWriter) {
		var req map[string]any
		if err := prw.Read(&req); err != nil {
			return
		}
		if req["Request"] == "GetValue" && req["Key"] == "ProductVersion" {
			_ = prw.Write(map[string]any{"Key": "ProductVersion", "Request": "GetValue", "Value": "27.2.1"})
		}
		_ = prw.Read(&req) // Goodbye, or EOF
	})
	device := DeviceEntry{
		Address:          "fd00::1",
		Rsd:              RsdHandshakeResponse{Services: map[string]RsdServiceEntry{"com.apple.mobile.lockdown.remote.trusted": {Port: 61001}}},
		UserspaceTUN:     true,
		UserspaceTUNHost: "127.0.0.1",
		UserspaceTUNPort: agentPort,
	}

	version, err := GetProductVersion(device)
	require.NoError(t, err)
	assert.Equal(t, "27.2.1", version.String())
	assert.Equal(t, 61001, <-asked)
}

// All of a tunnel-only device's lockdown values (the image mounter reads its
// ECID from them) come from the tunnel's trusted lockdown service too.
func TestGetValuesPlistOfATunnelOnlyDevice(t *testing.T) {
	agentPort, asked := shimAgent(t, func(prw PlistCodecReadWriter) {
		var req map[string]any
		if err := prw.Read(&req); err != nil {
			return
		}
		if _, keyed := req["Key"]; req["Request"] == "GetValue" && !keyed {
			_ = prw.Write(map[string]any{"Request": "GetValue", "Value": map[string]any{"ProductVersion": "27.2.1", "UniqueChipID": uint64(0x1234567890)}})
		}
		_ = prw.Read(&req) // Goodbye, or EOF
	})
	device := DeviceEntry{
		Address:          "fd00::1",
		Rsd:              RsdHandshakeResponse{Services: map[string]RsdServiceEntry{"com.apple.mobile.lockdown.remote.trusted": {Port: 61001}}},
		UserspaceTUN:     true,
		UserspaceTUNHost: "127.0.0.1",
		UserspaceTUNPort: agentPort,
	}

	values, err := GetValuesPlist(device)
	require.NoError(t, err)
	assert.Equal(t, uint64(0x1234567890), values["UniqueChipID"])
	assert.Equal(t, "27.2.1", values["ProductVersion"])
	assert.Equal(t, 61001, <-asked)
}
