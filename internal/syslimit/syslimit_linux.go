//go:build linux

package syslimit

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

func inspectAndRaiseLimits() osCaps {
	caps := osCaps{
		PortStart: 32768,
		PortEnd:   60999,
	}

	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim); err == nil {
		caps.SoftNoFile = rlim.Cur
		caps.HardNoFile = rlim.Max
		caps.RaisedNoFile = rlim.Cur

		target := rlim.Max
		if target > 262144 {
			target = 262144
		}
		if rlim.Cur < target {
			newLim := syscall.Rlimit{Cur: target, Max: rlim.Max}
			if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &newLim); err == nil {
				caps.RaisedNoFile = target
			}
		}
	} else {
		caps.SoftNoFile = 4096
		caps.HardNoFile = 4096
		caps.RaisedNoFile = 4096
	}

	if data, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) == 2 {
			if p1, err1 := strconv.Atoi(fields[0]); err1 == nil {
				if p2, err2 := strconv.Atoi(fields[1]); err2 == nil && p2 > p1 {
					caps.PortStart = p1
					caps.PortEnd = p2
				}
			}
		}
	}

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
						caps.TotalRAMBytes = kb * 1024
					}
				}
				break
			}
		}
	}

	return caps
}
