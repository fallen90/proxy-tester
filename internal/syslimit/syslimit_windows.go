//go:build windows

package syslimit

func inspectAndRaiseLimits() osCaps {
	return osCaps{
		SoftNoFile:   16384,
		HardNoFile:   16384,
		RaisedNoFile: 16384,
		PortStart:    49152,
		PortEnd:      65535,
	}
}
