// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sbom

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/DataDog/agent-payload/v5/cyclonedx_v1_4"
	"github.com/DataDog/agent-payload/v5/sbom"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DataDog/datadog-agent/test/e2e-framework/testing/utils/e2e/client/agentclient"
	fakeintakeclient "github.com/DataDog/datadog-agent/test/fakeintake/client"
	fakeflare "github.com/DataDog/datadog-agent/test/fakeintake/client/flare"
)

// flareBOM holds what the tests read of the host-sbom.json of a flare, the
// encoding/json rendering of a cyclonedx_v1_4.Bom, whose oneofs encoding/json
// cannot read back.
type flareBOM struct {
	Components []struct {
		Name       string `json:"name"`
		Properties []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"properties"`
	} `json:"components"`
}

// lastSeenRunning returns the LastSeenRunning of the component named name, and
// whether the component carries one.
func (bom flareBOM) lastSeenRunning(name string) (int64, bool) {
	for _, comp := range bom.Components {
		if comp.Name != name {
			continue
		}
		var props []*cyclonedx_v1_4.Property
		for _, p := range comp.Properties {
			props = append(props, &cyclonedx_v1_4.Property{Name: p.Name, Value: &p.Value})
		}
		return lastSeenRunning(&cyclonedx_v1_4.Component{Properties: props})
	}
	return 0, false
}

// sentHostSBOM is a host SBOM with a body that fake intake collected, as
// encoding/json renders its BOM.
type sentHostSBOM struct {
	collected time.Time
	rendering string
}

// sentHostSBOMs returns the host SBOMs with a body that fake intake collected
// at since or later, the newest last.
func sentHostSBOMs(c require.TestingT, intake *fakeintakeclient.Client, since time.Time) []sentHostSBOM {
	agg := fetchSBOMs(c, intake)
	var sent []sentHostSBOM
	for _, id := range agg.GetNames() {
		for _, p := range agg.GetPayloadsByName(id) {
			if p.GetType() != sbom.SBOMSourceType_HOST_FILE_SYSTEM || p.GetCyclonedx() == nil || p.GetCollectedTime().Before(since) {
				continue
			}
			data, err := json.MarshalIndent(p.GetCyclonedx(), "", "  ")
			require.NoError(c, err)
			sent = append(sent, sentHostSBOM{collected: p.GetCollectedTime(), rendering: string(data)})
		}
	}
	slices.SortFunc(sent, func(a, b sentHostSBOM) int { return a.collected.Compare(b.collected) })
	return sent
}

// newestSentHostSBOM returns when fake intake collected its newest host SBOM
// with a body, or the zero time.
func (s *hostInstallUsageSuite) newestSentHostSBOM() time.Time {
	sent := sentHostSBOMs(s.T(), s.Fakeintake, time.Time{})
	if len(sent) == 0 {
		return time.Time{}
	}
	return sent[len(sent)-1].collected
}

// requestFlare asks the running Agent for a flare, which it sends to fake
// intake under an email of its own, and returns the flare once fake intake
// shows it. Fake intake keeps its SBOMs, which the suite reads.
func (s *hostInstallUsageSuite) requestFlare() fakeflare.Flare {
	s.T().Helper()
	require.EventuallyWithT(s.T(), func(c *assert.CollectT) {
		assert.NoError(c, s.Fakeintake.GetServerHealth())
	}, 5*time.Minute, 20*time.Second, "fake intake never became healthy")

	email := fmt.Sprintf("sbom-flare-%d@test.com", time.Now().UnixNano())
	var out string
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		out, err = s.Env().Agent.Client.FlareWithError(agentclient.WithArgs([]string{"--email", email, "--send"}))
		if err == nil {
			break
		}
		s.T().Logf("flare attempt %d failed: %v", attempt, err)
	}
	s.T().Logf("flare command output:\n%s", out)
	s.Require().NoError(err, "the flare command failed three times")

	var flare fakeflare.Flare
	require.EventuallyWithT(s.T(), func(c *assert.CollectT) {
		latest, err := s.Fakeintake.GetLatestFlare()
		require.NoError(c, err)
		require.Equal(c, email, latest.GetEmail(), "fake intake shows another flare last")
		flare = latest
	}, 2*time.Minute, 5*time.Second, "fake intake never showed the flare sent as %s", email)
	_, err = flare.GetFile("local")
	s.Require().Error(err, "the command built the flare itself, without the host SBOM of the Agent")
	return flare
}

// assertFlareHoldsLastSent checks that content, the host-sbom.json of a flare,
// renders a host SBOM fake intake collected at newest or later, newest being
// its newest host SBOM before the flare. On a miss, it writes the flare's and
// the newest rendering under the output directory of the session.
func (s *hostInstallUsageSuite) assertFlareHoldsLastSent(content string, newest time.Time) {
	if s.EventuallyWithTf(func(c *assert.CollectT) {
		for _, sent := range sentHostSBOMs(c, s.Fakeintake, newest) {
			if sent.rendering == content {
				return
			}
		}
		assert.Failf(c, "no host SBOM matches", "fake intake collected no host SBOM since %s that matches the flare's", newest)
	}, 2*time.Minute, 10*time.Second, "the host SBOM of the flare is none that the Agent sent since %s", newest) {
		return
	}

	dir := s.SessionOutputDir()
	s.NoError(os.WriteFile(filepath.Join(dir, "flare-host-sbom.json"), []byte(content), 0o644))
	if sent := sentHostSBOMs(s.T(), s.Fakeintake, newest); len(sent) > 0 {
		s.NoError(os.WriteFile(filepath.Join(dir, "sent-host-sbom.json"), []byte(sent[len(sent)-1].rendering), 0o644))
	}
	s.T().Logf("the host SBOM of the flare and the newest one sent are under %s", dir)
}

// TestHostFlare checks that a flare carries the host SBOM the Agent sent last,
// with the runtime usage of cron.
func (s *hostInstallUsageSuite) TestHostFlare() {
	// 10m: the test runs first and waits out the Agent start and its first
	// host scans.
	if !s.EventuallyWithTf(func(c *assert.CollectT) {
		running := false
		for _, sb := range hostUsageSBOMs(c, s.Fakeintake) {
			if ts, _ := lastSeenRunning(findComponent(sb.components, "cron")); ts > 0 {
				running = true
			}
		}
		assert.True(c, running, "no host SBOM shows cron running yet")
	}, 10*time.Minute, 15*time.Second, "no host SBOM ever showed cron running") {
		return
	}

	newest := s.newestSentHostSBOM()
	flare := s.requestFlare()
	content, err := flare.GetFileContent("host-sbom.json")
	s.Require().NoError(err, "the flare carries no host SBOM")
	var bom flareBOM
	s.Require().NoError(json.Unmarshal([]byte(content), &bom))
	if ts, _ := bom.lastSeenRunning("cron"); !s.Positivef(ts, "the host SBOM of the flare shows cron unused, as a scan before the runtime usage merges") {
		return
	}
	s.assertFlareHoldsLastSent(content, newest)
}

// assertFlareKeepsSBOMAfterFailure checks that a flare taken after a failed
// host scan carries the host SBOM the Agent sent before it, as the back end
// keeps it, and notes the failure, which names root.
func (s *hostInstallUsageSuite) assertFlareKeepsSBOMAfterFailure(root string) {
	newest := s.newestSentHostSBOM()
	flare := s.requestFlare()
	log, err := flare.GetFileContent("flare_creation.log")
	s.Require().NoError(err)
	s.Contains(log, "the last host scan failed")
	s.Contains(log, root)
	content, err := flare.GetFileContent("host-sbom.json")
	if s.NoError(err, "the flare dropped the host SBOM sent before the failed scan") {
		s.assertFlareHoldsLastSent(content, newest)
	}
}
