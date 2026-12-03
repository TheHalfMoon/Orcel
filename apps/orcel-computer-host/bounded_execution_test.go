// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"
)

// SG-000036 bounded execution: the point read and the point-bound semantic
// action are the only new shapes, each validated before any native work.
func boundExecutionRequest(op string) hostRequest {
	pid := uint32(10)
	start := uint64(20)
	nonce := uint64(30)
	return hostRequest{
		Protocol:                protocolGeneration,
		Op:                      op,
		HWND:                    1,
		ExpectedPID:             &pid,
		ExpectedStartGeneration: &start,
		ExpectedWindowNonce:     &nonce,
	}
}

func intPtr(value int) *int { return &value }

func TestPointReadNeedsBothCoordinatesAndNothingElse(t *testing.T) {
	read := boundExecutionRequest("observe_window")
	read.X, read.Y = intPtr(30), intPtr(40)
	if err := validateRequest(read); err != nil {
		t.Fatalf("a bound point read was refused: %+v", err)
	}
	half := boundExecutionRequest("observe_window")
	half.X = intPtr(30)
	if err := validateRequest(half); err == nil || err.Code != "invalid_request" {
		t.Fatalf("a point read with only x was accepted: %+v", err)
	}
	rooted := read
	rooted.ElementRuntimeID = "42.1"
	if err := validateRequest(rooted); err == nil || err.Code != "invalid_request" {
		t.Fatalf("a point read with a subtree root was accepted: %+v", err)
	}
	tree := read
	tree.RefTree = true
	if err := validateRequest(tree); err == nil || err.Code != "invalid_request" {
		t.Fatalf("a point read with a ref tree was accepted: %+v", err)
	}
	unbound := read
	unbound.ExpectedWindowNonce = nil
	if err := validateRequest(unbound); err == nil || err.Code != "invalid_request" {
		t.Fatalf("an unbound point read was accepted: %+v", err)
	}
}

func TestOnlyActivationPatternsArePointBound(t *testing.T) {
	for _, action := range []string{"invoke", "toggle", "select", "expand_collapse"} {
		req := boundExecutionRequest("semantic_action")
		req.SemanticAction = action
		req.ElementRuntimeID = "42.1.7"
		req.X, req.Y = intPtr(30), intPtr(40)
		if err := validateRequest(req); err != nil {
			t.Fatalf("point-bound %s was refused: %+v", action, err)
		}
		// A point-bound action still needs the exact element it names.
		req.ElementRuntimeID = ""
		if err := validateRequest(req); err == nil || err.Code != "invalid_request" {
			t.Fatalf("point-bound %s without a runtime id was accepted: %+v", action, err)
		}
	}
	for _, action := range []string{"set_value", "scroll"} {
		req := boundExecutionRequest("semantic_action")
		req.SemanticAction = action
		req.ElementRuntimeID = "42.1.7"
		req.Value = "text"
		req.ScrollY = 1
		req.X, req.Y = intPtr(30), intPtr(40)
		if err := validateRequest(req); err == nil || err.Code != "invalid_request" {
			t.Fatalf("point-bound %s was accepted: %+v", action, err)
		}
	}
	half := boundExecutionRequest("semantic_action")
	half.SemanticAction = "invoke"
	half.ElementRuntimeID = "42.1.7"
	half.Y = intPtr(40)
	if err := validateRequest(half); err == nil || err.Code != "invalid_request" {
		t.Fatalf("a point-bound action with only y was accepted: %+v", err)
	}
	// expand_collapse exists only point-bound; the other actions keep their
	// unbound form unchanged.
	unbound := boundExecutionRequest("semantic_action")
	unbound.SemanticAction = "expand_collapse"
	unbound.ElementRuntimeID = "42.1.7"
	if err := validateRequest(unbound); err == nil || err.Code != "invalid_request" {
		t.Fatalf("an unbound expand_collapse was accepted: %+v", err)
	}
	unbound.SemanticAction = "invoke"
	if err := validateRequest(unbound); err != nil {
		t.Fatalf("an unbound invoke was refused: %+v", err)
	}
}

func TestBoundedClickNeedsNoRawInputTickAndIsNeverPointerInput(t *testing.T) {
	req := boundExecutionRequest("semantic_action")
	req.SemanticAction = "invoke"
	req.ElementRuntimeID = "42.1.7"
	req.X, req.Y = intPtr(30), intPtr(40)
	if isPointerInput(req.Op) {
		t.Fatal("a bounded click was classed as pointer input")
	}
	if err := validateRequest(req); err != nil {
		t.Fatalf("a bounded click needs no raw-input tick: %+v", err)
	}
}
