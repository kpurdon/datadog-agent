// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build docker

package docker

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/api/types/image"
	v1 "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/fx"

	"github.com/DataDog/datadog-agent/comp/core/config"
	log "github.com/DataDog/datadog-agent/comp/core/log/def"
	logmock "github.com/DataDog/datadog-agent/comp/core/log/mock"
	workloadmeta "github.com/DataDog/datadog-agent/comp/core/workloadmeta/def"
	workloadmetafxmock "github.com/DataDog/datadog-agent/comp/core/workloadmeta/fx-mock"
	workloadmetamock "github.com/DataDog/datadog-agent/comp/core/workloadmeta/mock"
	"github.com/DataDog/datadog-agent/pkg/util/docker"
	"github.com/DataDog/datadog-agent/pkg/util/fxutil"
)

func Test_extractGPUDeviceIDs(t *testing.T) {
	tests := []struct {
		name     string
		envVars  []string
		expected []string
	}{
		{
			name:     "single GPU UUID",
			envVars:  []string{"PATH=/usr/bin", "NVIDIA_VISIBLE_DEVICES=GPU-aec058b1-c18e-236e-c14d-49d2990fda0f"},
			expected: []string{"GPU-aec058b1-c18e-236e-c14d-49d2990fda0f"},
		},
		{
			name:     "multiple GPU UUIDs",
			envVars:  []string{"NVIDIA_VISIBLE_DEVICES=GPU-aec058b1-c18e-236e-c14d-49d2990fda0f,GPU-bec058b1-d18e-336e-d14d-59d2990fda1f"},
			expected: []string{"GPU-aec058b1-c18e-236e-c14d-49d2990fda0f", "GPU-bec058b1-d18e-336e-d14d-59d2990fda1f"},
		},
		{
			name:     "all GPUs",
			envVars:  []string{"NVIDIA_VISIBLE_DEVICES=all"},
			expected: []string{"all"},
		},
		{
			name:     "none",
			envVars:  []string{"NVIDIA_VISIBLE_DEVICES=none"},
			expected: []string{"none"},
		},
		{
			name:     "void",
			envVars:  []string{"NVIDIA_VISIBLE_DEVICES=void"},
			expected: []string{"void"},
		},
		{
			name:     "empty value",
			envVars:  []string{"NVIDIA_VISIBLE_DEVICES="},
			expected: nil,
		},
		{
			name:     "no NVIDIA_VISIBLE_DEVICES",
			envVars:  []string{"PATH=/usr/bin", "HOME=/root"},
			expected: nil,
		},
		{
			name:     "empty env vars",
			envVars:  []string{},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractGPUDeviceIDs(tt.envVars)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func Test_LayersFromDockerHistoryAndInspect(t *testing.T) {
	var emptySize int64
	var noDiffCmd = "ENV var=dummy"

	var nonEmptySize int64 = 1
	var cmd = "COPY dummy.sh ."

	var baseTimeUnix int64
	var baseTime = time.Unix(baseTimeUnix, 0)

	var layerID = "dummy id"

	tests := []struct {
		name     string
		history  []image.HistoryResponseItem
		inspect  image.InspectResponse
		expected []workloadmeta.ContainerImageLayer
	}{
		{
			name: "Layer with CreatedBy and positive Size is assigned a digest",
			history: []image.HistoryResponseItem{
				{
					Size:      nonEmptySize,
					CreatedBy: cmd,
					Created:   baseTimeUnix,
				},
			},
			inspect: image.InspectResponse{
				RootFS: image.RootFS{
					Layers: []string{layerID},
				},
			},
			expected: []workloadmeta.ContainerImageLayer{
				{
					DiffID:    layerID,
					SizeBytes: nonEmptySize,
					History: &v1.History{
						Created:    &baseTime,
						CreatedBy:  cmd,
						EmptyLayer: false,
					},
				},
			},
		},
		{
			name: "Inherited layer with no CreatedBy and no Size is detected and is assigned a digest",
			history: []image.HistoryResponseItem{
				{
					Size:    emptySize,
					Created: baseTimeUnix,
				},
			},
			inspect: image.InspectResponse{
				RootFS: image.RootFS{
					Layers: []string{layerID},
				},
			},
			expected: []workloadmeta.ContainerImageLayer{
				{
					DiffID:    layerID,
					SizeBytes: emptySize,
					History: &v1.History{
						Created:    &baseTime,
						EmptyLayer: true,
					},
				},
			},
		},
		{
			name: "Layer with CreatedBy and empty Size is NOT assigned a digest",
			history: []image.HistoryResponseItem{
				{
					Size:      emptySize,
					CreatedBy: noDiffCmd,
					Created:   baseTimeUnix,
				},
			},
			inspect: image.InspectResponse{
				RootFS: image.RootFS{
					Layers: []string{layerID},
				},
			},
			expected: []workloadmeta.ContainerImageLayer{
				{
					SizeBytes: emptySize,
					History: &v1.History{
						CreatedBy:  noDiffCmd,
						Created:    &baseTime,
						EmptyLayer: true,
					},
				},
			},
		},
		{
			name: "Mix of layers with and without digests are merged in the proper order",
			history: []image.HistoryResponseItem{
				{ // "2" in the expected field
					Size:      nonEmptySize,
					Created:   baseTimeUnix,
					CreatedBy: cmd,
				},
				{
					Size:      emptySize,
					Created:   baseTimeUnix,
					CreatedBy: noDiffCmd,
				},
				{ // "1" in the expected field
					Size:    emptySize,
					Created: baseTimeUnix,
				},
			},
			inspect: image.InspectResponse{
				RootFS: image.RootFS{
					Layers: []string{"1", "2"},
				},
			},
			expected: []workloadmeta.ContainerImageLayer{
				{
					DiffID:    "1",
					SizeBytes: emptySize,
					History: &v1.History{
						Created:    &baseTime,
						EmptyLayer: true,
					},
				},
				{
					SizeBytes: emptySize,
					History: &v1.History{
						Created:    &baseTime,
						CreatedBy:  noDiffCmd,
						EmptyLayer: true,
					},
				},
				{
					DiffID:    "2",
					SizeBytes: nonEmptySize,
					History: &v1.History{
						Created:    &baseTime,
						CreatedBy:  cmd,
						EmptyLayer: false,
					},
				},
			},
		},
		{
			name: "Number of assignable history layers exceeds inspect layers does not result in panic",
			history: []image.HistoryResponseItem{
				{
					Size:      nonEmptySize,
					CreatedBy: cmd,
					Created:   baseTimeUnix,
				},
				{
					Size:      nonEmptySize,
					CreatedBy: cmd,
					Created:   baseTimeUnix,
					ID:        "abc",
				},
			},
			inspect: image.InspectResponse{
				RootFS: image.RootFS{
					Layers: []string{"1"},
				},
			},
			expected: []workloadmeta.ContainerImageLayer{
				{
					DiffID:    "",
					SizeBytes: nonEmptySize,
					History: &v1.History{
						Created:    &baseTime,
						CreatedBy:  cmd,
						EmptyLayer: false,
					},
				},
				{
					DiffID:    "abc",
					SizeBytes: nonEmptySize,
					History: &v1.History{
						Created:    &baseTime,
						CreatedBy:  cmd,
						EmptyLayer: false,
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			layers := layersFromDockerHistoryAndInspect(tt.history, tt.inspect)
			assert.ElementsMatchf(t, tt.expected, layers, "Expected layers and actual layers returned do not match")
		})
	}
}

func TestTakeTags(t *testing.T) {
	c := &collector{}
	assert.Empty(t, c.takeTags("old", []string{"alpine:latest", "alpine:3"}))
	assert.Equal(t, []string{"old"}, c.takeTags("new", []string{"alpine:latest"}))
	assert.Empty(t, c.takeTags("new", []string{"alpine:latest"}))
	assert.Equal(t, []string{"old", "new"}, c.takeTags("newer", []string{"alpine:3", "alpine:latest"}))
	// An image that lost its tags, as on an untag or a delete, holds none of
	// them.
	assert.Empty(t, c.takeTags("newer", nil))
	assert.Empty(t, c.imagesByTag)
	// The images that held them, read again, hold none either.
	assert.Empty(t, c.takeTags("old", nil))
	assert.Empty(t, c.takeTags("new", nil))
	assert.Empty(t, c.tagsByImage)
}

const (
	oldImageID = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	newImageID = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// fakeImages answers for each image ID with the inspects queued for it. A
// read takes the next inspect, the last one stays, and nil is a missing
// image. A repo tag reads the image whose next inspect holds it. Like
// DockerUtil, GetPreferredImageName keeps the first name of each image.
type fakeImages struct {
	mu        sync.Mutex
	summaries []image.Summary
	inspects  map[string][]*image.InspectResponse
	names     map[string]string
}

func (f *fakeImages) set(id string, inspects ...*image.InspectResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inspects == nil {
		f.inspects = make(map[string][]*image.InspectResponse)
	}
	f.inspects[id] = inspects
}

func (f *fakeImages) Images(context.Context, bool) ([]image.Summary, error) {
	return f.summaries, nil
}

func (f *fakeImages) ImageInspect(_ context.Context, ref string) (image.InspectResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := ref
	for imgID, queue := range f.inspects {
		if len(queue) > 0 && queue[0] != nil && slices.Contains(queue[0].RepoTags, ref) {
			id = imgID
		}
	}
	queue := f.inspects[id]
	if len(queue) == 0 {
		return image.InspectResponse{}, errors.New("no such image: " + ref)
	}
	if len(queue) > 1 {
		f.inspects[id] = queue[1:]
	}
	if queue[0] == nil {
		return image.InspectResponse{}, errors.New("no such image: " + ref)
	}
	return *queue[0], nil
}

func (f *fakeImages) ImageHistory(context.Context, string) ([]image.HistoryResponseItem, error) {
	return nil, nil
}

func (f *fakeImages) GetPreferredImageName(imageID string, repoTags []string, repoDigests []string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name, ok := f.names[imageID]; ok {
		return name
	}
	if f.names == nil {
		f.names = make(map[string]string)
	}
	f.names[imageID] = docker.PreferredImageName(imageID, repoTags, repoDigests)
	return f.names[imageID]
}

// alpineImage returns the inspect of an alpine image with tags.
func alpineImage(id string, tags ...string) *image.InspectResponse {
	return &image.InspectResponse{ID: id, RepoTags: tags, RepoDigests: []string{"alpine@" + id}}
}

// queueRefreshes makes the collector queue the reads it would run later, and
// returns a function that runs them until none is left, failing after max.
func queueRefreshes(t *testing.T) func(max int) {
	var queue []func()
	old := afterFunc
	t.Cleanup(func() { afterFunc = old })
	afterFunc = func(_ time.Duration, f func()) { queue = append(queue, f) }
	return func(max int) {
		for n := 0; len(queue) > 0; n++ {
			require.Less(t, n, max, "the collector keeps reading images again")
			f := queue[0]
			queue = queue[1:]
			f()
		}
	}
}

func newImageCollector(t *testing.T, images *fakeImages) *collector {
	store := fxutil.Test[workloadmetamock.Mock](t, fx.Options(
		fx.Provide(func() log.Component { return logmock.New(t) }),
		fx.Provide(func() config.Component { return config.NewMock(t) }),
		fx.Supply(context.Background()),
		workloadmetafxmock.MockModule(workloadmeta.NewParams()),
	))
	return &collector{store: store, images: images}
}

// assertImage checks the name and the repo tags of the image of id in the
// store.
func assertImage(t assert.TestingT, store workloadmeta.Component, id, name string, tags ...string) {
	img, err := store.GetImage(id)
	if !assert.NoError(t, err) {
		return
	}
	assert.Equal(t, name, img.Name)
	assert.Equal(t, tags, img.RepoTags)
}

func TestHandleImageEventTagMove(t *testing.T) {
	images := &fakeImages{}
	c := newImageCollector(t, images)
	images.set(oldImageID, alpineImage(oldImageID, "alpine:3"))
	images.set(newImageID, alpineImage(newImageID))
	require.NoError(t, c.handleImageEvent(t.Context(), &docker.ImageEvent{ImageID: oldImageID, Action: events.ActionTag}, nil))
	assertImage(t, c.store, oldImageID, "alpine:3", "alpine:3")

	images.set(oldImageID, alpineImage(oldImageID))
	images.set(newImageID, alpineImage(newImageID, "alpine:3"))
	require.NoError(t, c.handleImageEvent(t.Context(), &docker.ImageEvent{ImageID: newImageID, Action: events.ActionTag}, nil))
	assertImage(t, c.store, newImageID, "alpine:3", "alpine:3")
	assertImage(t, c.store, oldImageID, "alpine")
}

// TestHandleImageEventPullMissingHolder checks that an image that lost its tag
// to a pull is read again until Docker finds it. The containerd image store
// finds it only after the event, as a dangling image, with no tags and no
// digests.
func TestHandleImageEventPullMissingHolder(t *testing.T) {
	refresh := queueRefreshes(t)
	images := &fakeImages{}
	c := newImageCollector(t, images)
	images.set(oldImageID, alpineImage(oldImageID, "alpine:3"))
	require.NoError(t, c.handleImageEvent(t.Context(), &docker.ImageEvent{ImageID: "alpine:3", Action: events.ActionPull}, nil))
	assertImage(t, c.store, oldImageID, "alpine:3", "alpine:3")

	images.set(oldImageID, nil, nil, &image.InspectResponse{ID: oldImageID})
	images.set(newImageID, alpineImage(newImageID, "alpine:3"))
	require.NoError(t, c.handleImageEvent(t.Context(), &docker.ImageEvent{ImageID: "alpine:3", Action: events.ActionPull}, nil))
	assertImage(t, c.store, newImageID, "alpine:3", "alpine:3")
	refresh(len(imageRefreshDelays))
	assertImage(t, c.store, oldImageID, oldImageID)
}

// TestHandleImageEventTagMovesBetweenReads checks that an image read again
// before one of its tags moved to an image read after it is read once more.
func TestHandleImageEventTagMovesBetweenReads(t *testing.T) {
	const thirdImageID = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	refresh := queueRefreshes(t)
	images := &fakeImages{}
	c := newImageCollector(t, images)
	images.set(oldImageID, alpineImage(oldImageID, "alpine:3"))
	images.set(thirdImageID, alpineImage(thirdImageID, "alpine:edge"))
	require.NoError(t, c.handleImageEvent(t.Context(), &docker.ImageEvent{ImageID: oldImageID, Action: events.ActionTag}, nil))
	require.NoError(t, c.handleImageEvent(t.Context(), &docker.ImageEvent{ImageID: thirdImageID, Action: events.ActionTag}, nil))

	// alpine:3 moves to new, and alpine:edge moves to old and back while the
	// collector reads old, then third.
	images.set(newImageID, alpineImage(newImageID, "alpine:3"))
	images.set(oldImageID, alpineImage(oldImageID, "alpine:edge"), alpineImage(oldImageID))
	require.NoError(t, c.handleImageEvent(t.Context(), &docker.ImageEvent{ImageID: newImageID, Action: events.ActionTag}, nil))
	assertImage(t, c.store, newImageID, "alpine:3", "alpine:3")
	assertImage(t, c.store, thirdImageID, "alpine:edge", "alpine:edge")
	refresh(1)
	assertImage(t, c.store, oldImageID, "alpine")
}

// TestHandleImageEventSameTagTwice checks that the collector stops reading
// images again when Docker reports one tag on two images.
func TestHandleImageEventSameTagTwice(t *testing.T) {
	refresh := queueRefreshes(t)
	images := &fakeImages{}
	c := newImageCollector(t, images)
	images.set(oldImageID, alpineImage(oldImageID, "alpine:3"))
	images.set(newImageID, alpineImage(newImageID, "alpine:3"))
	require.NoError(t, c.handleImageEvent(t.Context(), &docker.ImageEvent{ImageID: oldImageID, Action: events.ActionTag}, nil))
	require.NoError(t, c.handleImageEvent(t.Context(), &docker.ImageEvent{ImageID: newImageID, Action: events.ActionTag}, nil))
	refresh(1)
	assertImage(t, c.store, oldImageID, "alpine:3", "alpine:3")
	assertImage(t, c.store, newImageID, "alpine:3", "alpine:3")
}

// TestGenerateEventsFromImageListTagMove checks the initial listing of an
// image read before its tag moved to an image read after.
func TestGenerateEventsFromImageListTagMove(t *testing.T) {
	images := &fakeImages{summaries: []image.Summary{{ID: newImageID}, {ID: oldImageID}}}
	c := newImageCollector(t, images)
	images.set(oldImageID, alpineImage(oldImageID, "alpine:3"), alpineImage(oldImageID))
	images.set(newImageID, alpineImage(newImageID, "alpine:3"))
	require.NoError(t, c.generateEventsFromImageList(t.Context()))
	assertImage(t, c.store, newImageID, "alpine:3", "alpine:3")
	assertImage(t, c.store, oldImageID, "alpine")
}
