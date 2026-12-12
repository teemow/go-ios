package imagemounter

import (
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/Masterminds/semver"
	"github.com/danielpaulus/go-ios/ios"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	lockdownPort = 61001
	mounterPort  = 61003
)

// tunnelOnlyDevice stands in for a device reached through its tunnel alone
// (over Wi-Fi), which is in no usbmuxd device list: a userspace-tunnel agent
// takes go-ios's 20-byte preamble (IPv6 address, little-endian port), answers
// RSDCheckin as a shim service does, and serves the trusted lockdown service
// (its values with the ECID) or the image mounter's shim, by the port asked
// for. mounter serves each image mounter connection; ports gets every port
// asked for.
func tunnelOnlyDevice(t *testing.T, mounter func(prw ios.PlistCodecReadWriter)) (ios.DeviceEntry, <-chan int) {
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
				port := int(binary.LittleEndian.Uint32(pre[16:]))
				asked <- port
				prw := ios.NewPlistCodecReadWriter(c, c)
				var req map[string]any
				if err := prw.Read(&req); err != nil || req["Request"] != "RSDCheckin" {
					return
				}
				_ = prw.Write(map[string]any{"Request": "RSDCheckin"})
				_ = prw.Write(map[string]any{"Request": "StartService"})
				switch port {
				case lockdownPort:
					if err := prw.Read(&req); err != nil || req["Request"] != "GetValue" {
						return
					}
					_ = prw.Write(map[string]any{"Request": "GetValue", "Value": map[string]any{"UniqueChipID": uint64(0x1234567890)}})
					_ = prw.Read(&req) // EOF
				case mounterPort:
					mounter(prw)
				}
			}()
		}
	}()
	return ios.DeviceEntry{
		Address: "fd00::1",
		Rsd: ios.RsdHandshakeResponse{Services: map[string]ios.RsdServiceEntry{
			"com.apple.mobile.lockdown.remote.trusted": {Port: lockdownPort},
			serviceName + ".shim.remote":               {Port: mounterPort},
		}},
		UserspaceTUN:     true,
		UserspaceTUNHost: "127.0.0.1",
		UserspaceTUNPort: ln.Addr().(*net.TCPAddr).Port,
	}, asked
}

// The personalized mounter reads a tunnel-only device's ECID from the
// trusted lockdown service and reaches mobile_image_mounter through its shim,
// also when it reconnects before asking Apple for a signature.
func TestPersonalizedMounterOfATunnelOnlyDevice(t *testing.T) {
	signature := []byte{0xde, 0xad, 0xbe, 0xef}
	device, asked := tunnelOnlyDevice(t, func(prw ios.PlistCodecReadWriter) {
		var req map[string]any
		if err := prw.Read(&req); err != nil || req["Command"] != "LookupImage" || req["ImageType"] != "Personalized" {
			return
		}
		_ = prw.Write(map[string]any{"ImageSignature": []any{signature}, "Status": "Complete"})
		_ = prw.Read(&req) // EOF
	})

	mounter, err := NewPersonalizedDeveloperDiskImageMounter(device, semver.MustParse("27.2.1"))
	require.NoError(t, err)
	defer mounter.Close()
	assert.Equal(t, uint64(0x1234567890), mounter.ecid)
	assert.Equal(t, lockdownPort, <-asked)
	assert.Equal(t, mounterPort, <-asked)

	images, err := mounter.ListImages()
	require.NoError(t, err)
	assert.Equal(t, [][]byte{signature}, images)

	reconnected, err := mounter.closeAndReconnect()
	require.NoError(t, err)
	defer reconnected.Close()
	assert.Equal(t, mounterPort, <-asked)
	images, err = reconnected.ListImages()
	require.NoError(t, err)
	assert.Equal(t, [][]byte{signature}, images)
}
