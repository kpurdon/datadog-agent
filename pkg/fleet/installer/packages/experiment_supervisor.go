// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build darwin || aix

package packages

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/DataDog/datadog-agent/pkg/fleet/installer/packages/experiment"
	"github.com/DataDog/datadog-agent/pkg/fleet/installer/paths"
	"github.com/DataDog/datadog-agent/pkg/util/log"
)

// The unit supervisor gives the configuration experiment what systemd gives
// the Linux experiment units (datadog-agent.service.tmpl,
// datadog-agent-installer.service.tmpl) and neither launchd nor SRC does:
//
//   - timeout $EXPERIMENT_TIMEOUT: the experiment ends once its deadline passes;
//   - ExecStopPost=/bin/false and OnFailure=datadog-agent.service: whenever the
//     experiment ends -- its deadline removed by a stop or a promote, its
//     deadline passed, or one of its units failed -- the stable units start;
//   - Conflicts=: the experiment and stable units never run together. The hook
//     swaps the Agent units when it starts the experiment; the supervisor swaps
//     the installer daemon, the one unit the hook runs in;
//   - BindsTo= on the experiment installer daemon: it goes away with the
//     experiment.
//
// It keeps no state of its own. Its only inputs are the deadline the hooks
// write and remove, and what the service manager reports about the units, so
// every tick, and a relaunched supervisor, starts from the same facts. Unlike
// Linux, where the other experiment units are Restart=on-failure, a failed exit
// of an experiment unit ends the experiment: Fleet's health check only sees the
// installer daemon's configuration, so a configuration under which a unit
// cannot run would otherwise be promoted.
//
// It runs as its own unit, outside both installer daemon units, so it can
// replace either daemon. The service manager keeps it running while there is an
// experiment to supervise or to wind down, and removes the experiment unit
// definitions last, before it exits. What differs between platforms is what the
// service manager is and what it reports (see experimentPlatform): this file
// holds the decisions.

const (
	// configExperimentDeadlineWindow bounds how long a configuration experiment may run before the
	// unit supervisor treats it as failed. It matches the EXPERIMENT_TIMEOUT=3000s the Linux
	// experiment unit runs the Agent under (datadog-agent.service.tmpl), so an experiment is bounded
	// the same way on both platforms.
	configExperimentDeadlineWindow = 50 * time.Minute

	// configExperimentDeadlineSkew is how far past its window a deadline may lie before it is taken
	// for a clock that moved backwards rather than a real bound (experiment.Deadline.Expired). It
	// keeps a clock step of a few minutes from ending a healthy experiment.
	configExperimentDeadlineSkew = 10 * time.Minute
)

// Vars so tests can shorten them.
var (
	// unitsTickInterval is how often the supervisor checks the experiment.
	unitsTickInterval = 2 * time.Second
	// unitsStartGrace bounds how long the supervisor waits for an experiment Agent that is not
	// running yet while an installer command runs: the one starting the experiment.
	unitsStartGrace = 2 * time.Minute
	// unitsStartTimeout bounds how long the start hook waits for the experiment Agent to run. It is
	// shorter than unitsStartGrace, so a start that times out has rolled back before the supervisor
	// stops waiting for it.
	unitsStartTimeout = time.Minute
	// unitsStopTimeout bounds how long the stop and promote hooks wait for the stable Agent.
	unitsStopTimeout = 2 * time.Minute
	// unitsPollInterval is how often a platform waits for one unit to run.
	unitsPollInterval = 200 * time.Millisecond
)

// configExperimentLockPath is the installer's package database. Every installer
// command holds its exclusive file lock for its whole run, hooks included, so
// the unit supervisor takes it before it swaps the installer daemon
// (experiment.TryLock).
var configExperimentLockPath = filepath.Join(paths.PackagesPath, "packages.db")

// experimentPlatform is what the unit supervisor needs from the service manager
// a platform runs its units under: launchd's jobs on macOS, SRC's subsystems on
// AIX. Each platform file implements it and assigns it to platform.
type experimentPlatform interface {
	// checkExperiment reads the deadline and asks the service manager about the experiment units.
	checkExperiment(ctx context.Context) (experimentCheck, error)
	// restoreStableAgent stops the experiment Agent units and starts the stable ones.
	restoreStableAgent(ctx context.Context) error
	// ensureSupportUnits makes sure the units that run throughout an experiment
	// still do, and restarts them when restart is set so they pick up a promoted
	// configuration.
	ensureSupportUnits(ctx context.Context, restart bool)
	// daemonState reports whether the installer daemon in variant runs, and whether its definition
	// exists.
	daemonState(ctx context.Context, variant experiment.Variant) (running, present bool, err error)
	// swapDaemon replaces the installer daemon in from with the one in to, restoring from when to
	// cannot be started.
	swapDaemon(ctx context.Context, from, to experiment.Variant) error
	// startDaemon starts the installer daemon in variant, whose definition already exists.
	startDaemon(ctx context.Context, variant experiment.Variant) error
	// removeIdleDaemon removes what a daemon in variant left behind when it is defined but not
	// running.
	removeIdleDaemon(ctx context.Context, variant experiment.Variant)
	// ensureStableDaemon makes sure the host keeps an installer daemon.
	ensureStableDaemon(ctx context.Context) error
	// removeExperimentUnits removes the experiment unit definitions. The installer daemon's is
	// removed last: it is what keeps the supervisor alive until here.
	removeExperimentUnits(ctx context.Context) error
	// waitAgent waits for the Agent unit in variant to run, for up to timeout. With exitIsFinal, a
	// unit that exits before it is found running stops the wait: an experiment unit is never
	// relaunched.
	waitAgent(ctx context.Context, variant experiment.Variant, timeout time.Duration, exitIsFinal bool) error
}

// experimentState is what checkExperiment finds.
type experimentState int

const (
	// experimentRunning is an experiment whose deadline lies ahead and whose units run.
	experimentRunning experimentState = iota
	// experimentPending is an experiment whose deadline lies ahead but whose Agent does not run: an
	// installer command may still be starting it.
	experimentPending
	// experimentOver is an experiment with no deadline, a deadline that passed, or a unit that
	// failed.
	experimentOver
)

// experimentCheck is what checkExperiment finds, and why.
type experimentCheck struct {
	state  experimentState
	reason string
	// daemonPending reports a running experiment whose installer daemon is still the stable one.
	daemonPending bool
}

// checkExperiment reads the deadline and asks the platform about the experiment
// units.
func checkExperiment(ctx context.Context) (experimentCheck, error) {
	return platform.checkExperiment(ctx)
}

// superviseUnits is the supervisor's main loop. Every unitsTickInterval it
// either leaves a healthy experiment running, or converges the host to the
// stable units; once the host is back on them, it exits.
//
// It never returns an error, and recovers a panic in a step: an error exit would
// only have the service manager start it again, and the next tick starts from
// the same facts anyway. A stop by the service manager (a bootout, during an
// install or an uninstall) returns at once.
func superviseUnits(ctx context.Context) error {
	var pendingSince time.Time
	for {
		if ctx.Err() != nil {
			return nil
		}
		done, err := superviseUnitsStep(ctx, &pendingSince)
		if done {
			log.Infof("unit supervisor: the host runs its stable units")
			return nil
		}
		if err != nil {
			log.Errorf("unit supervisor: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(unitsTickInterval):
		}
	}
}

// superviseUnitsStep checks the experiment once and acts on it. pendingSince is
// when the supervisor first found an experiment Agent that is not running yet,
// while an installer command runs; it is reset once the experiment runs. It
// reports done once the host is back on its stable units.
func superviseUnitsStep(ctx context.Context, pendingSince *time.Time) (done bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			done, err = false, fmt.Errorf("panic: %v", r)
		}
	}()
	check, err := checkExperiment(ctx)
	if err != nil {
		return false, err
	}
	switch check.state {
	case experimentRunning:
		*pendingSince = time.Time{}
		if check.daemonPending {
			return false, startExperimentDaemon(ctx)
		}
		return false, nil
	case experimentPending:
		if installerCommandRunning() {
			if pendingSince.IsZero() {
				*pendingSince = time.Now()
			}
			if time.Since(*pendingSince) < unitsStartGrace {
				return false, nil
			}
			check.reason = fmt.Sprintf("%s after %s", check.reason, unitsStartGrace)
		}
	}
	return convergeToStable(ctx, check.reason)
}

// startExperimentDaemon replaces the stable installer daemon with the
// experiment one, once no installer command runs: the command that started the
// experiment runs inside the stable daemon. If the experiment daemon cannot be
// started, the stable one is loaded back (platform.swapDaemon) and the
// experiment ends.
func startExperimentDaemon(ctx context.Context) error {
	if idle, err := awaitNoInstallerCommand(ctx); err != nil || !idle {
		return err
	}
	if err := platform.swapDaemon(ctx, experiment.Stable, experiment.Experiment); err != nil {
		log.Errorf("unit supervisor: %v; ending the experiment", err)
		if err := experimentDeadline().Clear(); err != nil {
			return fmt.Errorf("could not clear the deadline: %w", err)
		}
	}
	return nil
}

// awaitNoInstallerCommand waits up to unitsTickInterval for no installer
// command to run, and reports whether none does. It takes the installer's lock
// only to know that, and releases it at once: a daemon about to be swapped may
// be finishing a request, which reads the package states through a command that
// takes the same lock. Held across the swap, the lock would keep that daemon
// from exiting until the service manager kills it.
func awaitNoInstallerCommand(ctx context.Context) (bool, error) {
	lock, err := awaitInstallerLock(ctx, unitsTickInterval)
	if err != nil || lock == nil {
		return false, err
	}
	releaseInstallerLock(lock)
	return true, nil
}

// convergeToStable brings the host back to its stable units, and reports done
// once nothing of the experiment is left. Each step is skipped when it is
// already done, so a tick that could not finish is picked up by the next one
// without restarting what already came back.
//
//  1. The experiment Agent units go and the stable ones start, without waiting
//     for any installer command: the host is never left without an Agent for
//     longer than the swap takes.
//  2. The installer daemon is handed back once no installer command runs: the
//     command that ended the experiment may still be running in the experiment
//     daemon. The lock is not held across the swap (awaitNoInstallerCommand).
//  3. Under the installer's lock, the deadline and the experiment definitions
//     are removed, the experiment installer daemon's last: it is what keeps the
//     supervisor alive until here. They are left to the next tick if a start
//     came in since step 2, which the deadline tells.
func convergeToStable(ctx context.Context, reason string) (bool, error) {
	if reason != "" {
		log.Warnf("unit supervisor: %s; starting the stable units", reason)
	}
	if err := platform.restoreStableAgent(ctx); err != nil {
		return false, fmt.Errorf("could not bring the stable Agent units back: %w", err)
	}
	platform.ensureSupportUnits(ctx, false)

	// The command that ended the experiment may still be running in the
	// experiment daemon: hand the daemon back as soon as it exits, rather than on
	// the next tick.
	if idle, err := awaitNoInstallerCommand(ctx); err != nil || !idle {
		return false, err
	}
	// A start that came in while the Agent units were handed back is left to the
	// next tick. Each write of the deadline is unique (experiment.Deadline.Read),
	// so step 3 can tell one that comes in during the swap.
	deadline, err := experimentDeadline().Read()
	if err != nil {
		return false, fmt.Errorf("could not read the deadline: %w", err)
	}
	if deadline != "" {
		if check, err := checkExperiment(ctx); err == nil && check.state == experimentRunning {
			return false, nil
		}
	}
	daemonRunning, daemonPresent, err := platform.daemonState(ctx, experiment.Experiment)
	if err != nil {
		return false, fmt.Errorf("could not ask the service manager about the experiment installer daemon: %w", err)
	}
	switch {
	case daemonRunning:
		if err := platform.swapDaemon(ctx, experiment.Experiment, experiment.Stable); err != nil {
			return false, err
		}
	case daemonPresent:
		platform.removeIdleDaemon(ctx, experiment.Experiment)
	}
	// Whatever happened to the experiment daemon, the host keeps a daemon.
	if err := platform.ensureStableDaemon(ctx); err != nil {
		return false, err
	}

	lock, err := awaitInstallerLock(ctx, unitsTickInterval)
	if err != nil || lock == nil {
		return false, err
	}
	defer releaseInstallerLock(lock)
	if current, err := experimentDeadline().Read(); err != nil || current != deadline {
		// A start wrote its own deadline during the swap: what is left belongs to it.
		return false, err
	}
	if err := experimentDeadline().Clear(); err != nil {
		return false, fmt.Errorf("could not clear the deadline: %w", err)
	}
	// A leftover experiment definition is not loaded at boot: failing to remove
	// one only keeps the supervisor coming back to try again.
	if err := platform.removeExperimentUnits(ctx); err != nil {
		return false, fmt.Errorf("could not remove the experiment unit definitions: %w", err)
	}
	return true, nil
}

// endExperiment removes the deadline, makes sure the supervisor runs to act on
// it, and waits for the stable Agent.
func endExperiment(ctx context.Context) error {
	if err := experimentDeadline().Clear(); err != nil {
		return fmt.Errorf("could not clear the experiment deadline: %w", err)
	}
	if err := ensureUnitSupervisor(ctx); err != nil {
		return err
	}
	return platform.waitAgent(ctx, experiment.Stable, unitsStopTimeout, false)
}

// tryInstallerLock takes the installer's lock if no installer command holds it,
// and returns nil, with no error, if one does.
func tryInstallerLock() (*os.File, error) {
	return experiment.TryLock(configExperimentLockPath)
}

// awaitInstallerLock waits up to window for no installer command to hold the
// installer's lock, and returns it once taken.
func awaitInstallerLock(ctx context.Context, window time.Duration) (*os.File, error) {
	return experiment.AwaitLock(ctx, configExperimentLockPath, window)
}

// releaseInstallerLock releases a lock tryInstallerLock took.
func releaseInstallerLock(lock *os.File) {
	if err := lock.Close(); err != nil {
		log.Warnf("could not release the installer lock: %v", err)
	}
}

// installerCommandRunning reports whether an installer command holds the
// installer's lock.
func installerCommandRunning() bool {
	lock, err := tryInstallerLock()
	if err != nil {
		log.Warnf("unit supervisor: %v", err)
		return false
	}
	if lock == nil {
		return true
	}
	releaseInstallerLock(lock)
	return false
}
