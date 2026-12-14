// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

package host

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/DataDog/agent-payload/v5/cyclonedx_v1_4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/DataDog/datadog-agent/comp/core/config"
	"github.com/DataDog/datadog-agent/comp/core/flare/helpers"
	"github.com/DataDog/datadog-agent/pkg/sbom/collectors"
	"github.com/DataDog/datadog-agent/pkg/util/pointer"
)

// setHostCollector registers c as the host collector, or none when c is nil,
// until the test ends. These tests build with the test tag alone, and
// collector.go wants trivy or windows.
func setHostCollector(t *testing.T, c collectors.Collector) {
	t.Helper()
	prev, had := collectors.Collectors[collectors.HostCollector]
	if c == nil {
		delete(collectors.Collectors, collectors.HostCollector)
	} else {
		collectors.Collectors[collectors.HostCollector] = c
	}
	t.Cleanup(func() {
		if had {
			collectors.Collectors[collectors.HostCollector] = prev
		} else {
			delete(collectors.Collectors, collectors.HostCollector)
		}
	})
}

// resetLastSent forgets what RecordSent kept, now and when the test ends.
func resetLastSent(t *testing.T) {
	t.Helper()
	reset := func() {
		lastSent.Lock()
		lastSent.sbom, lastSent.scanErr, lastSent.encodeErr = nil, nil, nil
		lastSent.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

// hostConfig returns a configuration that sets sbom.enabled to on and
// sbom.host.enabled to host.
func hostConfig(t *testing.T, on, host bool) config.Component {
	cfg := config.NewMock(t)
	cfg.SetInTest("sbom.enabled", on)
	cfg.SetInTest("sbom.host.enabled", host)
	return cfg
}

// provide builds a flare with the provider and returns it with its log.
func provide(t *testing.T, cfg config.Component) (*helpers.FlareBuilderMock, string) {
	t.Helper()
	fb := helpers.NewFlareBuilderMock(t, false)
	require.NoError(t, (&FlareProvider{Config: cfg}).ProvideFlare(t.Context(), fb))
	log, err := os.ReadFile(filepath.Join(fb.Root, "flare_creation.log"))
	require.NoError(t, err)
	return fb, string(log)
}

func testBOM(name string) *cyclonedx_v1_4.Bom {
	return &cyclonedx_v1_4.Bom{
		SpecVersion: "1.4",
		Components:  []*cyclonedx_v1_4.Component{{Name: name, Version: "1"}},
	}
}

// richBOM returns a BOM that sets the kinds of fields a host SBOM carries:
// optional scalars, enums, a timestamp, properties and the three license
// choices.
func richBOM() *cyclonedx_v1_4.Bom {
	scope := cyclonedx_v1_4.Scope_SCOPE_REQUIRED
	return &cyclonedx_v1_4.Bom{
		SpecVersion:  "1.4",
		Version:      pointer.Ptr(int32(1)),
		SerialNumber: pointer.Ptr("urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79"),
		Metadata: &cyclonedx_v1_4.Metadata{
			Timestamp: timestamppb.New(time.Date(2026, 12, 11, 8, 0, 0, 123, time.UTC)),
			Component: &cyclonedx_v1_4.Component{Type: cyclonedx_v1_4.Classification_CLASSIFICATION_OPERATING_SYSTEM, Name: "ubuntu", Version: "24.04"},
			Properties: []*cyclonedx_v1_4.Property{
				{Name: "datadog:scan:OSFallback", Value: pointer.Ptr("true")},
				{Name: "empty"},
			},
		},
		Components: []*cyclonedx_v1_4.Component{{
			Type:    cyclonedx_v1_4.Classification_CLASSIFICATION_LIBRARY,
			BomRef:  pointer.Ptr("1"),
			Name:    "openssl",
			Version: "3.0.2",
			Purl:    pointer.Ptr("pkg:deb/ubuntu/openssl@3.0.2"),
			Scope:   &scope,
			Hashes:  []*cyclonedx_v1_4.Hash{{Alg: cyclonedx_v1_4.HashAlg_HASH_ALG_SHA_256, Value: "ab12"}},
			Licenses: []*cyclonedx_v1_4.LicenseChoice{
				{Choice: &cyclonedx_v1_4.LicenseChoice_License{License: &cyclonedx_v1_4.License{License: &cyclonedx_v1_4.License_Id{Id: "Apache-2.0"}}}},
				{Choice: &cyclonedx_v1_4.LicenseChoice_License{License: &cyclonedx_v1_4.License{License: &cyclonedx_v1_4.License_Name{Name: "OpenSSL"}}}},
				{Choice: &cyclonedx_v1_4.LicenseChoice_Expression{Expression: "MIT OR BSD-3-Clause"}},
			},
			Properties: []*cyclonedx_v1_4.Property{{Name: "aquasecurity:trivy:PkgType", Value: pointer.Ptr("ubuntu")}},
		}},
	}
}

// flareJSON returns bom as a flare writes it.
func flareJSON(t *testing.T, bom *cyclonedx_v1_4.Bom) string {
	t.Helper()
	data, err := json.MarshalIndent(bom, "", "  ")
	require.NoError(t, err)
	return string(data)
}

// TestProvideFlare checks that a flare carries the host SBOM sent last in
// full, and notes the error of the last host scan when it failed.
func TestProvideFlare(t *testing.T) {
	openssl, zlib, rich := testBOM("openssl"), testBOM("zlib"), richBOM()
	scanErr := errors.New("rpmdb unreadable")
	const (
		failed  = "host-sbom.json: the last host scan failed: rpmdb unreadable"
		pending = "host-sbom.json: the first host SBOM has yet to go out"
	)

	tests := []struct {
		name      string
		on, host  bool
		collector bool
		sent      []func()
		want      *cyclonedx_v1_4.Bom // the host-sbom.json the flare holds, or nil
		wantLog   string              // the line the flare log holds, or ""
	}{
		{
			name: "SBOMs off", host: true, collector: true,
			sent: []func(){func() { RecordSent(openssl, nil) }},
		},
		{
			name: "host SBOM off", on: true, collector: true,
			sent: []func(){func() { RecordSent(openssl, nil) }},
		},
		{
			name: "no host collector", on: true, host: true,
			sent: []func(){func() { RecordSent(openssl, nil) }},
		},
		{
			name: "before the first host SBOM", on: true, host: true, collector: true,
			wantLog: pending,
		},
		{
			name: "host SBOM", on: true, host: true, collector: true,
			sent: []func(){func() { RecordSent(rich, nil) }},
			want: rich,
		},
		{
			name: "failed scan after a host SBOM", on: true, host: true, collector: true,
			sent: []func(){func() { RecordSent(openssl, nil) }, func() { RecordSent(nil, scanErr) }},
			want: openssl, wantLog: failed,
		},
		{
			name: "failed scan before any host SBOM", on: true, host: true, collector: true,
			sent:    []func(){func() { RecordSent(nil, scanErr) }},
			wantLog: failed,
		},
		{
			name: "heartbeat after a failed scan", on: true, host: true, collector: true,
			sent: []func(){func() { RecordSent(openssl, nil) }, func() { RecordSent(nil, scanErr) }, func() { RecordSent(nil, nil) }},
			want: openssl,
		},
		{
			name: "host SBOM after a failed scan", on: true, host: true, collector: true,
			sent: []func(){func() { RecordSent(openssl, nil) }, func() { RecordSent(nil, scanErr) }, func() { RecordSent(zlib, nil) }},
			want: zlib,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resetLastSent(t)
			if tt.collector {
				setHostCollector(t, collectors.NewMockCollector())
			} else {
				setHostCollector(t, nil)
			}
			for _, send := range tt.sent {
				send()
			}

			fb, log := provide(t, hostConfig(t, tt.on, tt.host))
			if tt.want != nil {
				fb.AssertFileContent(flareJSON(t, tt.want), "host-sbom.json")
			} else {
				fb.AssertNoFileExists("host-sbom.json")
			}
			if tt.wantLog != "" {
				assert.Contains(t, log, tt.wantLog)
			} else {
				assert.NotContains(t, log, "host-sbom.json")
			}
		})
	}
}

// TestProvideFlareEncodingFailure checks that a host SBOM that fails to encode
// leaves the one sent before it, with its error, until a later one encodes.
func TestProvideFlareEncodingFailure(t *testing.T) {
	resetLastSent(t)
	setHostCollector(t, collectors.NewMockCollector())
	cfg := hostConfig(t, true, true)
	openssl, zlib := testBOM("openssl"), testBOM("zlib")
	// protobuf refuses a string that is invalid UTF-8.
	unencodable := &cyclonedx_v1_4.Bom{
		SpecVersion: "1.4",
		Components:  []*cyclonedx_v1_4.Component{{Name: "caf\xe9", Version: "1"}},
	}
	const failed = "host-sbom.json: unable to keep the host SBOM last sent: "

	RecordSent(openssl, nil)
	RecordSent(unencodable, nil)
	fb, log := provide(t, cfg)
	fb.AssertFileContent(flareJSON(t, openssl), "host-sbom.json")
	assert.Contains(t, log, failed)
	assert.Contains(t, log, "invalid UTF-8")

	RecordSent(nil, nil)
	fb, log = provide(t, cfg)
	fb.AssertFileContent(flareJSON(t, openssl), "host-sbom.json")
	assert.Contains(t, log, failed, "a heartbeat clears the error")

	RecordSent(zlib, nil)
	fb, log = provide(t, cfg)
	fb.AssertFileContent(flareJSON(t, zlib), "host-sbom.json")
	assert.NotContains(t, log, "host-sbom.json")
}

// TestRecordSentWhileFlaring lets the race detector check that flares read
// what another goroutine records.
func TestRecordSentWhileFlaring(t *testing.T) {
	resetLastSent(t)
	setHostCollector(t, collectors.NewMockCollector())
	provider := &FlareProvider{Config: hostConfig(t, true, true)}
	builders := make([]*helpers.FlareBuilderMock, 20)
	for i := range builders {
		builders[i] = helpers.NewFlareBuilderMock(t, false)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 100 {
			if i%3 == 0 {
				RecordSent(nil, errors.New("scan failed"))
			} else {
				RecordSent(testBOM("openssl"), nil)
			}
		}
	})
	for _, fb := range builders {
		assert.NoError(t, provider.ProvideFlare(t.Context(), fb))
	}
	wg.Wait()
}
