//go:build windows

// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0

package main

// semanticHumanPriorityHold is the HUMAN-PRIORITY HOOK for semantic actions,
// SG-000036 bounded clicks included.
//
// PR #888 (open) adds the founder's rule for raw desktop input and window
// actions: the agent holds for at least 3 seconds after the person's last
// input. Semantic actions were recorded there as future work, and the
// founder's confirmation of the rule for them is pending, so this hook holds
// nothing yet and adds no conflicting rule. It runs on the native worker
// immediately before a UIA pattern call, after the target was revalidated.
// When the rule is confirmed, the hold goes here: a non-nil error refuses the
// action before anything is sent.
func semanticHumanPriorityHold(hostRequest) error {
	return nil
}
