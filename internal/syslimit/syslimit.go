package syslimit

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"

	"proxy-tester/internal/types"
)

type osCaps struct {
	SoftNoFile    uint64
	HardNoFile    uint64
	RaisedNoFile  uint64
	PortStart     int
	PortEnd       int
	TotalRAMBytes uint64
}

// DetectAndTune inspects system limits (FD caps, ephemeral ports, RAM, CPUs),
// raises RLIMIT_NOFILE safely if permitted, and computes concurrency bounds.
func DetectAndTune(requestedConcurrency int, estimatedFDsPerProxy int) types.SystemProfile {
	if estimatedFDsPerProxy < 1 {
		estimatedFDsPerProxy = 1
	}

	caps := inspectAndRaiseLimits()
	numCPU := runtime.NumCPU()
	if numCPU < 1 {
		numCPU = 1
	}

	portsAvail := caps.PortEnd - caps.PortStart + 1
	if portsAvail <= 0 {
		portsAvail = 16384
	}

	usableFD := int64(caps.RaisedNoFile) - 256
	if usableFD < 64 {
		usableFD = 64
	}

	fdCap := int(usableFD) / estimatedFDsPerProxy
	portCap := (portsAvail * 75) / (100 * estimatedFDsPerProxy)
	if portCap < 64 {
		portCap = maxInt(64, portsAvail/2)
	}

	memCap := 32768
	if caps.TotalRAMBytes > 0 {
		// Allow ~512KB worst-case headroom per concurrent task (stacks, TLS state, buffers)
		c := int(caps.TotalRAMBytes / (512 * 1024))
		if c < memCap {
			memCap = c
		}
	}

	recMax := minInt(fdCap, minInt(portCap, memCap))
	if recMax < 64 {
		recMax = 64
	}
	if recMax > 32768 {
		recMax = 32768
	}

	recInit := minInt(recMax, maxInt(128, numCPU*128))
	autoScaled := requestedConcurrency <= 0
	effective := requestedConcurrency
	if autoScaled {
		effective = recInit
	} else if effective > fdCap && fdCap > 64 {
		// Clamp only if explicitly requested concurrency exceeds OS file descriptor hard cap
		effective = fdCap
	}

	return types.SystemProfile{
		OS:                   runtime.GOOS,
		Arch:                 runtime.GOARCH,
		NumCPU:               numCPU,
		SoftNoFile:           caps.SoftNoFile,
		HardNoFile:           caps.HardNoFile,
		RaisedNoFile:         caps.RaisedNoFile,
		EphemeralPortStart:   caps.PortStart,
		EphemeralPortEnd:     caps.PortEnd,
		EphemeralPortsAvail:  portsAvail,
		TotalRAMBytes:        caps.TotalRAMBytes,
		RecommendedInitial:   recInit,
		RecommendedMax:       recMax,
		EffectiveConcurrency: effective,
		AutoScaled:           autoScaled,
	}
}

// AdaptiveController implements AIMD concurrency scaling bounded by OS limits.
type AdaptiveController struct {
	mu          sync.Mutex
	cond        *sync.Cond
	limit       int
	minLimit    int
	maxLimit    int
	active      int
	peakActive  atomic.Int64
	peakLimit   atomic.Int64
	localErrors atomic.Int64
	completed   atomic.Int64
	autoScale   bool
}

// NewAdaptiveController initializes an AIMD permit gate.
func NewAdaptiveController(initial, minL, maxL int, autoScale bool) *AdaptiveController {
	if initial < 1 {
		initial = 1
	}
	if minL < 1 {
		minL = 1
	}
	if maxL < initial {
		maxL = initial
	}
	ac := &AdaptiveController{
		limit:     initial,
		minLimit:  minL,
		maxLimit:  maxL,
		autoScale: autoScale,
	}
	ac.cond = sync.NewCond(&ac.mu)
	ac.peakLimit.Store(int64(initial))
	return ac
}

// Acquire blocks until a concurrency permit is available or ctx is canceled.
func (a *AdaptiveController) Acquire(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}

	// Cancel waiter cleanly if context ends while waiting.
	stop := context.AfterFunc(ctx, func() {
		a.mu.Lock()
		a.cond.Broadcast()
		a.mu.Unlock()
	})
	defer stop()

	a.mu.Lock()
	for a.active >= a.limit {
		if ctx.Err() != nil {
			a.mu.Unlock()
			return false
		}
		a.cond.Wait()
	}
	a.active++
	curActive := a.active
	a.mu.Unlock()

	for {
		prev := a.peakActive.Load()
		if int64(curActive) <= prev || a.peakActive.CompareAndSwap(prev, int64(curActive)) {
			break
		}
	}
	return true
}

// Release frees one concurrency permit.
func (a *AdaptiveController) Release() {
	a.mu.Lock()
	if a.active > 0 {
		a.active--
	}
	a.cond.Signal()
	a.mu.Unlock()
}

// RecordCompletion notes a finished task and whether it encountered a local OS socket limit.
func (a *AdaptiveController) RecordCompletion(localSocketPressure bool) {
	a.completed.Add(1)
	if localSocketPressure {
		a.localErrors.Add(1)
	}
}

// Step evaluates recent telemetry and scales concurrency up or down (AIMD).
func (a *AdaptiveController) Step() (currentLimit, currentActive int) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.autoScale {
		return a.limit, a.active
	}

	errs := a.localErrors.Swap(0)
	done := a.completed.Swap(0)

	if errs > 0 {
		// Multiplicative decrease when kernel socket/port/FD pressure is observed
		newLim := a.limit / 2
		if newLim < a.minLimit {
			newLim = a.minLimit
		}
		a.limit = newLim
		// Cap future ceiling slightly below the point that caused OS pressure
		if a.maxLimit > newLim*3/2 {
			a.maxLimit = maxInt(a.minLimit, newLim*3/2)
		}
		a.cond.Broadcast()
	} else if done > 0 && a.active >= (a.limit*75)/100 && a.limit < a.maxLimit {
		// Additive increase while workers are saturated and kernel is healthy
		step := maxInt(64, a.limit/4)
		newLim := minInt(a.maxLimit, a.limit+step)
		a.limit = newLim
		if int64(newLim) > a.peakLimit.Load() {
			a.peakLimit.Store(int64(newLim))
		}
		a.cond.Broadcast()
	}

	return a.limit, a.active
}

// CurrentLimit returns the current concurrency cap.
func (a *AdaptiveController) CurrentLimit() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.limit
}

// PeakConcurrency returns the highest active concurrency observed.
func (a *AdaptiveController) PeakConcurrency() int {
	p := int(a.peakActive.Load())
	if p == 0 {
		return int(a.peakLimit.Load())
	}
	return p
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
