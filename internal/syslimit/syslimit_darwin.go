//go:build darwin

package syslimit

import (
	"encoding/binary"
	"syscall"
)

func inspectAndRaiseLimits() osCaps {
	caps := osCaps{
		PortStart: 49152,
		PortEnd:   65535,
	}

	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err == nil {
		caps.SoftNoFile = rlim.Cur
		caps.HardNoFile = rlim.Max
		caps.RaisedNoFile = rlim.Cur

		// On macOS, kern.maxfilesperproc caps Setrlimit even if rlim.Max is higher.
		maxPerProc := uint64(61440)
		if v, err := syscall.SysctlUint32("kern.maxfilesperproc"); err == nil && v > 0 {
			maxPerProc = uint64(v)
		}

		target := rlim.Max
		if target > maxPerProc {
			target = maxPerProc
		}
		if rlim.Cur < target {
			newLim := syscall.Rlimit{Cur: target, Max: rlim.Max}
			if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &newLim); err == nil {
				caps.RaisedNoFile = target
			} else if target > 10240 {
				// Fallback safe ceiling on restricted macOS environments
				newLim.Cur = 10240
				if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &newLim); err == nil {
					caps.RaisedNoFile = 10240
				}
			}
		}
		// Clamp effective FD ceiling by kern.maxfilesperproc so we don't assume 1M FDs exist
		if caps.RaisedNoFile > maxPerProc {
			caps.RaisedNoFile = maxPerProc
		}
	} else {
		caps.SoftNoFile = 4096
		caps.HardNoFile = 4096
		caps.RaisedNoFile = 4096
	}

	if v, err := syscall.SysctlUint32("net.inet.ip.portrange.first"); err == nil && v > 0 {
		caps.PortStart = int(v)
	}
	if v, err := syscall.SysctlUint32("net.inet.ip.portrange.last"); err == nil && v > 0 {
		caps.PortEnd = int(v)
	}
	if raw, err := syscall.Sysctl("hw.memsize"); err == nil && len(raw) > 0 {
		var buf [8]byte
		copy(buf[:], raw)
		caps.TotalRAMBytes = binary.LittleEndian.Uint64(buf[:])
	}

	return caps
}
