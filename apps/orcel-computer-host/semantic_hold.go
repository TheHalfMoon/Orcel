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
// nothing yet and adds no conflicting rule.
//
// Placement: nativeSemanticAction calls it first, before the window binding,
// the runtime-id lookup, the point check and the identity check. A hold can
// last seconds, during which the person may move, replace or close the
// target, so every target check must run after it; a check made before the
// hold would vouch for a window that may no longer exist. When the rule is
// confirmed, the hold goes here: a non-nil error refuses the action before
// anything is checked or sent.
func semanticHumanPriorityHold(hostRequest) error {
	return nil
}
