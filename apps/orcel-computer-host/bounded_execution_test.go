// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"testing"

	"github.com/TheHalfMoon/Orcel/apps/orcel-computer-host/third_party/hcu/semantic"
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

// atFramePoint sets a point inside a 400x300 frame.
func atFramePoint(req hostRequest) hostRequest {
	req.X, req.Y = intPtr(30), intPtr(40)
	req.FrameWidth, req.FrameHeight = 400, 300
	return req
}

func pointBound(action string) hostRequest {
	req := atFramePoint(boundExecutionRequest("semantic_action"))
	req.SemanticAction = action
	req.ElementRuntimeID = "42.1.7"
	req.ExpectedElement = &semantic.Expectation{ControlType: "Button", Name: "OK"}
	return req
}

func TestPointReadNeedsAFramePointAndNothingElse(t *testing.T) {
	read := atFramePoint(boundExecutionRequest("observe_window"))
	if err := validateRequest(read); err != nil {
		t.Fatalf("a bound point read was refused: %+v", err)
	}
	half := boundExecutionRequest("observe_window")
	half.X = intPtr(30)
	if err := validateRequest(half); err == nil || err.Code != "invalid_request" {
		t.Fatalf("a point read with only x was accepted: %+v", err)
	}
	noFrame := boundExecutionRequest("observe_window")
	noFrame.X, noFrame.Y = intPtr(30), intPtr(40)
	if err := validateRequest(noFrame); err == nil || err.Code != "invalid_request" {
		t.Fatalf("a point read without the frame size was accepted: %+v", err)
	}
	outside := atFramePoint(boundExecutionRequest("observe_window"))
	outside.X = intPtr(400)
	if err := validateRequest(outside); err == nil || err.Code != "invalid_request" {
		t.Fatalf("a point outside the frame was accepted: %+v", err)
	}
	negative := atFramePoint(boundExecutionRequest("observe_window"))
	negative.Y = intPtr(-1)
	if err := validateRequest(negative); err == nil || err.Code != "invalid_request" {
		t.Fatalf("a negative point was accepted: %+v", err)
	}
	huge := atFramePoint(boundExecutionRequest("observe_window"))
	huge.FrameWidth = maxCaptureWidth + 1
	if err := validateRequest(huge); err == nil || err.Code != "invalid_request" {
		t.Fatalf("a frame beyond the capture bounds was accepted: %+v", err)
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
	// Frame sizes belong to the two point shapes only.
	capture := boundExecutionRequest("capture_window")
	capture.FrameWidth, capture.FrameHeight = 400, 300
	if err := validateRequest(capture); err == nil || err.Code != "invalid_request" {
		t.Fatalf("a frame size on capture_window was accepted: %+v", err)
	}
}

func TestOnlyActivationPatternsArePointBound(t *testing.T) {
	for _, action := range []string{"invoke", "toggle", "select", "expand_collapse"} {
		req := pointBound(action)
		if err := validateRequest(req); err != nil {
			t.Fatalf("point-bound %s was refused: %+v", action, err)
		}
		// A point-bound action still needs the exact element it names.
		noID := req
		noID.ElementRuntimeID = ""
		if err := validateRequest(noID); err == nil || err.Code != "invalid_request" {
			t.Fatalf("point-bound %s without a runtime id was accepted: %+v", action, err)
		}
		// And the approved element's identity, so the host compares it.
		noIdentity := req
		noIdentity.ExpectedElement = nil
		if err := validateRequest(noIdentity); err == nil || err.Code != "invalid_request" {
			t.Fatalf("point-bound %s without expected_element was accepted: %+v", action, err)
		}
		noFrame := req
		noFrame.FrameWidth, noFrame.FrameHeight = 0, 0
		if err := validateRequest(noFrame); err == nil || err.Code != "invalid_request" {
			t.Fatalf("point-bound %s without the frame size was accepted: %+v", action, err)
		}
	}
	for _, action := range []string{"set_value", "scroll"} {
		req := pointBound(action)
		req.Value = "text"
		req.ScrollY = 1
		if err := validateRequest(req); err == nil || err.Code != "invalid_request" {
			t.Fatalf("point-bound %s was accepted: %+v", action, err)
		}
	}
	half := pointBound("invoke")
	half.X = nil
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
	req := pointBound("invoke")
	if isPointerInput(req.Op) {
		t.Fatal("a bounded click was classed as pointer input")
	}
	if err := validateRequest(req); err != nil {
		t.Fatalf("a bounded click needs no raw-input tick: %+v", err)
	}
}

// The frame fields travel in a strict /2 frame (unknown fields are refused
// there), and the bounds field appears only when a point read sets it.
func TestFramePointFieldsDecodeStrictlyAndBoundsAreOptional(t *testing.T) {
	line := []byte(`{"id":3,"protocol":"orcel-computer-host/2","op":"observe_window","x":30,"y":40,"frame_width":400,"frame_height":300,"window":{"kind":"hwnd","id":1,"expected_pid":10,"expected_start_generation":20,"expected_window_nonce":30}}`)
	req, problem := decodeRequest(line)
	if problem != nil {
		t.Fatalf("a /2 point read did not decode: %+v", problem)
	}
	if req.FrameWidth != 400 || req.FrameHeight != 300 || *req.X != 30 || *req.Y != 40 {
		t.Fatalf("frame point decoded wrongly: %+v", req)
	}
	plain, err := json.Marshal(elementFact{RuntimeID: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(plain) || containsKey(plain, "bounds") {
		t.Fatalf("an observed element carries bounds: %s", plain)
	}
	withBounds, err := json.Marshal(elementFact{RuntimeID: "1", Bounds: &boundsFact{X: 1, Y: 2, Width: 3, Height: 4}})
	if err != nil {
		t.Fatal(err)
	}
	if !containsKey(withBounds, "bounds") {
		t.Fatalf("a point read element lost its bounds: %s", withBounds)
	}
}

func containsKey(raw []byte, key string) bool {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return false
	}
	_, ok := fields[key]
	return ok
}
