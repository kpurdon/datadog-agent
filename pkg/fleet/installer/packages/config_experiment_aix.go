// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build aix

package packages

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/DataDog/datadog-agent/pkg/fleet/installer/config"
	"github.com/DataDog/datadog-agent/pkg/fleet/installer/packages/experiment"
	"github.com/DataDog/datadog-agent/pkg/fleet/installer/packages/user"
	"github.com/DataDog/datadog-agent/pkg/fleet/installer/paths"
	"github.com/DataDog/datadog-agent/pkg/util/log"
)

// configExperimentDeadlinePath is where the experiment's deadline is persisted.
// A package-level var, not a constant, so tests can point it at a temporary file
// instead of the real, root-owned directory.
//
// The unit supervisor and the experiment hooks act on this file, so it lives in
// a directory only root may write to (paths.RunPath), never in the Agent's own
// directories.
var configExperimentDeadlinePath = filepath.Join(paths.RunPath, "experiment-deadline")

// configExperimentStateOwner is the uid the deadline file and its directory must
// belong to before they are trusted: root. A package-level var so unprivileged
// tests can use their own uid.
var configExperimentStateOwner = 0

// experimentDeadline is the configuration experiment's deadline file.
func experimentDeadline() experiment.Deadline {
	return experiment.Deadline{Path: configExperimentDeadlinePath, OwnerUID: configExperimentStateOwner}
}

// configExperimentDirs are the Agent's stable and experiment configuration
// directories, the same pair the installer's own config.Directories manages. A
// package-level var for the same reason as configExperimentDeadlinePath: tests
// point it at a temporary state root.
var configExperimentDirs = config.Directories{StablePath: paths.AgentConfigDir, ExperimentPath: paths.AgentConfigDirExp}

// discardExperimentConfig puts the experiment configuration path back to resting
// on the stable one, so the daemon no longer reports an experiment. A start that
// fails must call it, since the installer returns the error without removing what
// it published.
func discardExperimentConfig(ctx context.Context) error {
	if err := configExperimentDirs.RemoveExperiment(context.WithoutCancel(ctx)); err != nil {
		return fmt.Errorf("could not discard the experiment configuration directory: %w", err)
	}
	return nil
}

// configExperiment swaps a set of subsystems between their stable and experiment
// variants: the Agent subsystems, which the start hook hands over and the unit
// supervisor hands back. The installer daemon is never in the set: only the
// supervisor, outside both daemon subsystems, swaps it.
type configExperiment struct {
	subsystems []string
}

// errRollbackFailed marks a start whose rollback could not restore every stable
// subsystem either.
var errRollbackFailed = errors.New("could not be rolled back")

// Start hands the set over to its experiment subsystems: the stable ones are
// stopped, the experiment ones started. If that fails partway, after some of the
// stable subsystems were already stopped, the stable subsystems are put back
// rather than left down with nothing in their place.
func (e configExperiment) Start(ctx context.Context) error {
	for _, subsystem := range e.subsystems {
		if err := srcStop(ctx, subsystem); err != nil {
			log.Warnf("could not stop %s: %v", subsystem, err)
		}
	}
	err := func() error {
		for _, subsystem := range e.subsystems {
			if err := srcStart(ctx, experimentSubsystem(subsystem)); err != nil {
				return err
			}
		}
		return nil
	}()
	if err == nil {
		return nil
	}
	if restoreErr := e.restoreStable(context.WithoutCancel(ctx)); restoreErr != nil {
		return fmt.Errorf("experiment failed to start (%w) and %w: %w", err, errRollbackFailed, restoreErr)
	}
	return err
}

// restoreStable stops the experiment subsystems and starts the stable ones.
//
// The subsystems are swapped one at a time: a stable subsystem is started only
// once its experiment twin has stopped, so the two never run at once, and a
// subsystem that fails does not keep the others from coming back. It is
// idempotent, so a supervisor tick that could not finish is picked up by the next
// one without restarting what already came back.
func (e configExperiment) restoreStable(ctx context.Context) error {
	for _, subsystem := range e.subsystems {
		if err := srcStop(ctx, experimentSubsystem(subsystem)); err != nil {
			log.Warnf("could not stop %s: %v", experimentSubsystem(subsystem), err)
		}
	}
	var errs []error
	for _, subsystem := range e.subsystems {
		if err := srcStart(ctx, subsystem); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// srcUserID and srcGroupID resolve the account a subsystem runs as, for the
// ownership of its stderr file.
func srcUserID(name string) (int, error) {
	return user.GetUserID(context.Background(), name)
}

func srcGroupID(name string) (int, error) {
	return user.GetGroupID(context.Background(), name)
}
