// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

// Package experiment holds the parts of the installer's configuration
// experiment lifecycle that the platforms with a unit supervisor share: the
// persisted experiment deadline and the installer lock the supervisor takes
// before it replaces the installer daemon.
package experiment

// Variant selects one of the two unit sets a configuration experiment swaps
// between.
type Variant int

const (
	// Stable is the unit set that runs normally, reading the stable
	// configuration directory.
	Stable Variant = iota
	// Experiment is the unit set a configuration experiment runs under: not
	// restarted on exit, reading the experiment configuration directory.
	Experiment
)
