// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

//go:build darwin || aix

package experiment

import (
	"context"
	"errors"
	"os"
	"time"
)

// errLock wraps every failure to take the installer's lock.
var errLock = errors.New("could not take the installer lock")

// lockRetry is how often AwaitLock tries the lock again.
const lockRetry = 50 * time.Millisecond

// TryLock takes the installer's lock on path if no installer command holds it,
// and returns nil, with no error, if one does. Closing the returned file
// releases it.
//
// The lock is the exclusive lock the package database's engine (bbolt) holds
// for as long as an installer command has the database open. It is taken
// directly, without opening the database, so a corrupt database or a full disk
// does not keep the supervisor from handing the installer daemon back.
func TryLock(path string) (*os.File, error) {
	return tryLockFile(path)
}

// AwaitLock waits up to window for no installer command to hold the installer's
// lock, and returns it once taken. It returns nil, with no error, when a
// command still holds it at the end of window.
func AwaitLock(ctx context.Context, path string, window time.Duration) (*os.File, error) {
	giveUp := time.Now().Add(window)
	for {
		lock, err := TryLock(path)
		if err != nil || lock != nil {
			return lock, err
		}
		if time.Now().After(giveUp) {
			return nil, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(lockRetry):
		}
	}
}
