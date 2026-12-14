// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

package host

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"

	"github.com/DataDog/agent-payload/v5/cyclonedx_v1_4"
	"google.golang.org/protobuf/proto"

	"github.com/DataDog/datadog-agent/comp/core/config"
	flaretypes "github.com/DataDog/datadog-agent/comp/core/flare/types"
	"github.com/DataDog/datadog-agent/pkg/sbom/collectors"
)

// FlareProvider adds to flares the host SBOM that the sbom check sent last.
type FlareProvider struct {
	Config config.Component
}

// lastSent holds what RecordSent keeps: the last host SBOM sent in full, as
// gzipped CycloneDX protobuf, and the errors that came after it. An SBOM that
// fails to encode leaves its error until a later one encodes.
var lastSent struct {
	sync.Mutex
	sbom      []byte
	scanErr   error
	encodeErr error
}

// RecordSent keeps for flares what the sbom check sends for the host: bom when
// the SBOM goes out in full, or scanErr when the scan failed. A heartbeat
// passes neither and clears the error of an earlier scan.
func RecordSent(bom *cyclonedx_v1_4.Bom, scanErr error) {
	var data []byte
	var encodeErr error
	if scanErr == nil && bom != nil {
		if data, encodeErr = gzipSBOM(bom); encodeErr != nil {
			encodeErr = fmt.Errorf("unable to keep the host SBOM last sent: %w", encodeErr)
		}
	}

	lastSent.Lock()
	defer lastSent.Unlock()
	switch {
	case scanErr != nil:
		lastSent.scanErr = fmt.Errorf("the last host scan failed: %w", scanErr)
	case bom == nil:
		lastSent.scanErr = nil
	case encodeErr != nil:
		lastSent.scanErr, lastSent.encodeErr = nil, encodeErr
	default:
		lastSent.sbom, lastSent.scanErr, lastSent.encodeErr = data, nil, nil
	}
}

// gzipSBOM returns bom as gzipped protobuf.
func gzipSBOM(bom *cyclonedx_v1_4.Bom) ([]byte, error) {
	data, err := proto.Marshal(bom)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return bytes.Clone(b.Bytes()), nil
}

// decodeSBOM returns as indented CycloneDX JSON the SBOM that gzipSBOM encoded
// into z.
func decodeSBOM(z []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(z))
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		return nil, err
	}
	var bom cyclonedx_v1_4.Bom
	if err := proto.Unmarshal(data, &bom); err != nil {
		return nil, err
	}
	return json.MarshalIndent(&bom, "", "  ")
}

// ProvideFlare adds the host SBOM that the sbom check sent last, and notes in
// the flare log the errors kept beside it, or that the first host SBOM has yet
// to go out. It acts only where the configuration and the build scan the host.
func (p *FlareProvider) ProvideFlare(_ context.Context, fb flaretypes.FlareBuilder) error {
	if !p.Config.GetBool("sbom.enabled") || !p.Config.GetBool("sbom.host.enabled") || collectors.GetHostScanner() == nil {
		return nil
	}

	lastSent.Lock()
	z, scanErr, encodeErr := lastSent.sbom, lastSent.scanErr, lastSent.encodeErr
	lastSent.Unlock()

	for _, err := range []error{encodeErr, scanErr} {
		if err != nil {
			_ = fb.Logf("host-sbom.json: %v", err)
		}
	}
	if z == nil {
		if scanErr == nil && encodeErr == nil {
			_ = fb.Logf("host-sbom.json: the first host SBOM has yet to go out")
		}
		return nil
	}
	data, err := decodeSBOM(z)
	if err != nil {
		return err
	}
	return fb.AddFileWithoutScrubbing("host-sbom.json", data)
}
