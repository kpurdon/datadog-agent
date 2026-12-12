// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build docker && trivy && containerd

package docker

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	cutil "github.com/DataDog/datadog-agent/pkg/util/containerd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContainerdSocketCandidates(t *testing.T) {
	assert.Equal(t, []string{
		"/host/run/containerd/containerd.sock",
		"/host/var/run/containerd/containerd.sock",
		"/run/containerd/containerd.sock",
	}, containerdSocketCandidates("/run/containerd/containerd.sock", "/host"))
	assert.Equal(t, []string{
		"/host/root/var/lib/docker/containerd.sock",
		"/var/lib/docker/containerd.sock",
	}, containerdSocketCandidates("/var/lib/docker/containerd.sock", "/host/root"))
	assert.Equal(t, []string{
		"/host/run/docker/containerd/containerd.sock",
		"/host/var/run/docker/containerd/containerd.sock",
		"/var/run/docker/containerd/containerd.sock",
	}, containerdSocketCandidates("/var/run/docker/containerd/containerd.sock", "/host"))
	assert.Equal(t, []string{"/run/containerd/containerd.sock"}, containerdSocketCandidates("/run/containerd/containerd.sock", ""))
}

func TestFindSocket(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "containerd.sock")
	l, err := net.Listen("unix", socket)
	require.NoError(t, err)
	defer l.Close()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o644))

	// A socket left by a listener that has gone refuses connections.
	stale := filepath.Join(dir, "stale.sock")
	sl, err := net.Listen("unix", stale)
	require.NoError(t, err)
	sl.(*net.UnixListener).SetUnlinkOnClose(false)
	require.NoError(t, sl.Close())

	got, err := findSocket([]string{filepath.Join(dir, "missing"), file, stale, socket})
	require.NoError(t, err)
	assert.Equal(t, socket, got)

	_, err = findSocket([]string{filepath.Join(dir, "missing"), file, stale})
	assert.ErrorIs(t, err, os.ErrNotExist)
	assert.ErrorContains(t, err, file+" is not a socket")
	assert.ErrorContains(t, err, stale)
	assert.NotContains(t, err.Error(), "\n")
}

// fakeContainerd is a non-nil client for tests of the store's cache.
type fakeContainerd struct {
	cutil.ContainerdItf
	closed *bool
}

func (c fakeContainerd) Close() error {
	*c.closed = true
	return nil
}

func TestContainerdStoreGet(t *testing.T) {
	errDial := errors.New("dial failed")
	var calls int
	var closed bool
	result := errDial
	s := containerdStore{lookup: func(context.Context) (cutil.ContainerdItf, string, error) {
		calls++
		if result != nil {
			return nil, "", result
		}
		return fakeContainerd{closed: &closed}, "moby", nil
	}}

	_, _, err := s.get(t.Context())
	assert.ErrorIs(t, err, errDial)
	_, _, err = s.get(t.Context())
	assert.ErrorIs(t, err, errDial)
	assert.Equal(t, 1, calls, "a failed lookup stands for storeRetryDelay")

	s.retryAt = time.Time{}
	result = nil
	cl, ns, err := s.get(t.Context())
	require.NoError(t, err)
	assert.NotNil(t, cl)
	assert.Equal(t, "moby", ns)
	_, _, err = s.get(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, calls, "a client stands")

	// A read that fails drops the client until storeRetryDelay has passed.
	errUnreadable := errors.New("layers unreadable")
	s.fail(t.Context(), errUnreadable)
	assert.True(t, closed)
	_, _, err = s.get(t.Context())
	assert.ErrorIs(t, err, errUnreadable)
	assert.Equal(t, 2, calls)
	s.retryAt = time.Time{}
	_, _, err = s.get(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 3, calls, "the next lookup reads the store again")

	// A cancelled scan leaves the client.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.fail(ctx, ctx.Err())
	cl, _, err = s.get(t.Context())
	require.NoError(t, err)
	assert.NotNil(t, cl)

	// A lookup cut short by its context sets no delay.
	calls = 0
	cut := containerdStore{lookup: func(ctx context.Context) (cutil.ContainerdItf, string, error) {
		calls++
		return nil, "", ctx.Err()
	}}
	_, _, err = cut.get(ctx)
	assert.ErrorIs(t, err, context.Canceled)
	_, _, err = cut.get(t.Context())
	assert.NoError(t, err)
	assert.Equal(t, 2, calls)

	calls = 0
	none := containerdStore{lookup: func(context.Context) (cutil.ContainerdItf, string, error) {
		calls++
		return nil, "", errNoContainerdStore
	}}
	_, _, err = none.get(t.Context())
	assert.ErrorIs(t, err, errNoContainerdStore)
	_, _, err = none.get(t.Context())
	assert.ErrorIs(t, err, errNoContainerdStore)
	assert.Equal(t, 1, calls, "a daemon with a graph driver stands for storeRetryDelay")
	none.retryAt = time.Time{}
	_, _, err = none.get(t.Context())
	assert.ErrorIs(t, err, errNoContainerdStore)
	assert.Equal(t, 2, calls, "the next lookup reads /info again")
}
