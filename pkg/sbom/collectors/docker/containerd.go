// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build docker && trivy && containerd

package docker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	workloadmeta "github.com/DataDog/datadog-agent/comp/core/workloadmeta/def"
	"github.com/DataDog/datadog-agent/pkg/config/env"
	"github.com/DataDog/datadog-agent/pkg/sbom"
	cutil "github.com/DataDog/datadog-agent/pkg/util/containerd"
	"github.com/DataDog/datadog-agent/pkg/util/docker"
	"github.com/DataDog/datadog-agent/pkg/util/log"
	"github.com/DataDog/datadog-agent/pkg/util/system/socket"
	"github.com/DataDog/datadog-agent/pkg/util/trivy"
)

// store caches the client of the daemon's containerd image store.
var store = containerdStore{lookup: lookupContainerdStore}

// storeRetryDelay is how long a failed lookup or read of the containerd image
// store stands before the next scan looks again.
const storeRetryDelay = 5 * time.Minute

// socketTimeout bounds the dial by which the Agent checks that it can connect
// to the containerd socket.
const socketTimeout = 500 * time.Millisecond

// containerdStore is the containerd image store of the Docker daemon.
type containerdStore struct {
	lookup func(context.Context) (cutil.ContainerdItf, string, error)

	mu      sync.Mutex
	cl      cutil.ContainerdItf
	ns      string
	err     error
	retryAt time.Time
}

// scanContainerdStore scans in place an image of the daemon's containerd
// image store, through containerd's snapshotter. Each scan holds a lease and
// a view snapshot in the daemon's namespace while it runs.
func (c *Collector) scanContainerdStore(ctx context.Context, imgMeta *workloadmeta.ContainerImageMetadata) (sbom.Report, error) {
	cl, ns, err := store.get(ctx)
	if err != nil {
		return nil, err
	}
	// The image ID of the containerd image store is the image's target digest.
	imgs, err := cl.ListImagesWithDigest(ns, imgMeta.ID)
	if err != nil {
		store.fail(ctx, err)
		return nil, err
	}
	if len(imgs) == 0 {
		return nil, fmt.Errorf("%w: image %s in namespace %s", errImageMissing, imgMeta.ID, ns)
	}
	meta := *imgMeta
	meta.Namespace = ns
	report, err := c.trivyCollector.ScanContainerdImageFromSnapshotter(ctx, &meta, imgs[0], cl, c.opts)
	if errors.Is(err, trivy.ErrLayerUnreadable) {
		store.fail(ctx, err)
	}
	return report, err
}

// get returns a client of the daemon's containerd image store and the
// namespace of its images. It keeps the client, and returns the error of a
// failed lookup or read until storeRetryDelay has passed.
func (s *containerdStore) get(ctx context.Context) (cutil.ContainerdItf, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cl != nil || time.Now().Before(s.retryAt) {
		return s.cl, s.ns, s.err
	}
	s.cl, s.ns, s.err = s.lookup(ctx)
	if s.err != nil && ctx.Err() == nil {
		s.retryAt = time.Now().Add(storeRetryDelay)
	}
	return s.cl, s.ns, s.err
}

// fail drops the client after err, a failure to read the store that the next
// scans would meet as well. They export their images until storeRetryDelay
// has passed and the next lookup reads /info again.
func (s *containerdStore) fail(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cl != nil {
		if err := s.cl.Close(); err != nil {
			log.Debugf("Unable to close the client of the containerd image store: %v", err)
		}
	}
	s.cl, s.ns, s.err = nil, "", err
	s.retryAt = time.Now().Add(storeRetryDelay)
}

// lookupContainerdStore connects to the daemon's containerd image store. It
// returns errNoContainerdStore when the daemon keeps its images with a graph
// driver, and errStoreNeedsSysAdmin when the Agent could not honor the
// opaque directories of the images, which their export does.
func lookupContainerdStore(ctx context.Context) (cutil.ContainerdItf, string, error) {
	du, err := docker.GetDockerUtil()
	if err != nil {
		return nil, "", err
	}
	info, ok, err := du.ContainerdStore(ctx)
	if err != nil {
		return nil, "", err
	}
	if !ok {
		return nil, "", errNoContainerdStore
	}
	canRead, err := trivy.CanReadContainerdOpaqueDirs()
	if err != nil {
		return nil, "", err
	}
	if !canRead {
		return nil, "", errStoreNeedsSysAdmin
	}
	sockPath, err := findSocket(containerdSocketCandidates(info.Address, hostRoot()))
	if err != nil {
		return nil, "", err
	}
	cl, err := cutil.NewContainerdUtilWithSocket(sockPath)
	if err != nil {
		return nil, "", err
	}
	return cl, info.Namespace, nil
}

// hostRoot returns the directory where the Agent sees the root of the host.
func hostRoot() string {
	if !env.IsContainerized() {
		return ""
	}
	if root := os.Getenv("HOST_ROOT"); root != "" {
		return root
	}
	return "/host"
}

// containerdSocketCandidates returns the paths where the Agent may find the
// containerd socket that the daemon reports at addr: under root, where /run
// and /var/run can each show as the other, then at addr itself.
func containerdSocketCandidates(addr, root string) []string {
	var paths []string
	if root != "" {
		// /var/run is often an absolute symlink to /run, which resolves
		// inside the Agent container when read under root.
		if rest, ok := strings.CutPrefix(addr, "/var/run/"); ok {
			paths = append(paths, filepath.Join(root, "run", rest))
		}
		paths = append(paths, filepath.Join(root, addr))
		if strings.HasPrefix(addr, "/run/") {
			paths = append(paths, filepath.Join(root, "var", addr))
		}
	}
	return append(paths, addr)
}

// findSocket returns the first of paths that is a socket the Agent can
// connect to. The containerd dialer retries a missing socket until its
// connection timeout, and logs an error for a socket it may not connect to,
// so the Agent checks the paths first.
func findSocket(paths []string) (string, error) {
	var errs socketErrors
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if fi.Mode()&os.ModeSocket == 0 {
			errs = append(errs, fmt.Errorf("%s is not a socket", p))
			continue
		}
		if _, err := socket.IsAvailable(p, socketTimeout); err != nil {
			errs = append(errs, err)
			continue
		}
		return p, nil
	}
	return "", errs
}

// socketErrors holds the error of each candidate socket path, which it
// reports on one line.
type socketErrors []error

func (e socketErrors) Error() string {
	msgs := make([]string, len(e))
	for i, err := range e {
		msgs[i] = err.Error()
	}
	return "containerd socket: " + strings.Join(msgs, ", ")
}

func (e socketErrors) Unwrap() []error {
	return e
}
