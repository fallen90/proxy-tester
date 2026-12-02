//go:build !darwin && !linux && !windows

package syslimit

import "syscall"

func inspectAndRaiseLimits() osCaps {
	caps := osCaps{
		SoftNoFile:   4096,
		HardNoFile:   4096,
		RaisedNoFile: 4096,
		PortStart:    49152,
		PortEnd:      65535,
	}
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err == nil {
		caps.SoftNoFile = rlim.Cur
		caps.HardNoFile = rlim.Max
		caps.RaisedNoFile = rlim.Cur
		if rlim.Cur < rlim.Max {
			target := rlim.Max
			if target > 65536 {
				target = 65536
			}
			newLim := syscall.Rlimit{Cur: target, Max: rlim.Max}
			if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &newLim); err == nil {
				caps.RaisedNoFile = target
			}
		}
	}
	return caps
}
