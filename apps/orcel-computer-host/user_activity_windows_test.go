//go:build windows

// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"testing"
	"time"
	"unsafe"
)

// The keyboard event overlays KEYBDINPUT on the INPUT union: its
// dwExtraInfo must sit where Windows reads it, inside the union.
func TestKeyboardEventCarriesTheMarkerInKeybdInputLayout(t *testing.T) {
	event := keyEvent(0x41, 0x1e, keyeventfScancode)
	overlay := (*keybdInput)(unsafe.Pointer(&event.mi))
	if overlay.wVk != 0x41 || overlay.wScan != 0x1e || overlay.dwFlags != keyeventfScancode {
		t.Fatalf("overlay=%+v", *overlay)
	}
	if overlay.dwExtraInfo != orcelInputMarker {
		t.Fatalf("keyboard dwExtraInfo=%#x marker=%#x", overlay.dwExtraInfo, orcelInputMarker)
	}
	if unsafe.Sizeof(keybdInput{}) > unsafe.Sizeof(mouseInput{}) {
		t.Fatal("KEYBDINPUT does not fit the INPUT union")
	}
	if mouseEvent(mouseeventfMove, 0, 0, 0).mi.dwExtraInfo != orcelInputMarker {
		t.Fatal("mouse events do not carry the marker")
	}
	if orcelInputMarker == 0 {
		t.Fatal("no marker: every injected event would count as the person's")
	}
	if uint32(orcelInputMarker)&touchPenSignatureMask == touchPenSignature {
		t.Fatalf("the marker %#x carries the touch and pen signature", orcelInputMarker)
	}
}

// The hook installs without elevation, reports itself running, and stops.
// It only observes: it sends nothing and passes every event on unchanged.
// Gated so it never installs hooks on a developer PC by default; CI sets
// ORCEL_TAKEOVER_HOOK_TEST=1 on Windows.
func TestPersonInputHookInstallsAndStops(t *testing.T) {
	if os.Getenv("ORCEL_TAKEOVER_HOOK_TEST") != "1" {
		t.Skip("set ORCEL_TAKEOVER_HOOK_TEST=1 to install and remove the low-level input hooks")
	}
	if err := requireInteractiveStation(); err != nil {
		t.Fatalf("no interactive window station: %v", err)
	}
	hook, err := startPersonInputHook()
	if err != nil {
		t.Fatalf("install the low-level hooks: %v", err)
	}
	if _, running := hook.counts(); !running {
		hook.stop()
		t.Fatal("the hook does not report running")
	}
	if _, err := startPersonInputHook(); err == nil {
		t.Fatal("a second hook started while one runs")
	}
	hook.stop()
	if _, running := hook.counts(); running {
		t.Fatal("a stopped hook still reports running")
	}
	again, err := startPersonInputHook()
	if err != nil {
		t.Fatalf("reinstall: %v", err)
	}
	again.stop()
}

// Gated: injects one absolute mouse move to where the pointer already is
// (Windows drops a zero-distance relative move before the hook), and
// requires the hook to count it as Orcel's own (the liveness canary rises)
// and not as the person's. Run only on an idle session with
// ORCEL_TAKEOVER_INJECT_LIVE=1; it never runs by default.
func TestOrcelsMarkedInjectionIsNotThePersonsLive(t *testing.T) {
	if os.Getenv("ORCEL_TAKEOVER_INJECT_LIVE") != "1" {
		t.Skip("set ORCEL_TAKEOVER_INJECT_LIVE=1 on an idle session to inject one mouse move to the pointer's own position")
	}
	if err := requireInteractiveStation(); err != nil {
		t.Fatalf("no interactive window station: %v", err)
	}
	hook, err := startPersonInputHook()
	if err != nil {
		t.Fatalf("install the low-level hooks: %v", err)
	}
	defer hook.stop()
	before, _ := hook.counts()
	tickBefore, err := currentLastInputTick()
	if err != nil {
		t.Fatal(err)
	}
	var point struct{ X, Y int32 }
	if ok, _, _ := procGetCursorPos.Call(uintptr(unsafe.Pointer(&point))); ok == 0 {
		t.Fatal("GetCursorPos failed")
	}
	nx, ny := virtualScreenNormalizedPoint(int(point.X), int(point.Y))
	move := mouseEvent(mouseeventfMove|mouseeventfAbsolute|mouseeventfVirtualDesk, nx, ny, 0)
	if err := sendInputs([]tagINPUT{move}); err != nil {
		t.Fatalf("inject: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	after, running := hook.counts()
	if !running {
		t.Fatal("the hook stopped")
	}
	if after.own <= before.own {
		t.Fatal("the hook did not count Orcel's own marked event: the liveness canary did not rise")
	}
	if after.hardware != before.hardware || after.foreign != before.foreign {
		t.Fatal("the hook counted the person's events around Orcel's own injection (was the session idle?)")
	}
	tickAfter, err := currentLastInputTick()
	if err != nil {
		t.Fatal(err)
	}
	if tickAfter == tickBefore {
		t.Log("the last-input tick did not move for the injected event; the hook is then the only in-action detector")
	}
}

// Gated: moving the focus must not move the last-input tick, or every input
// into a window that is not already in front would be held. Two disposable
// windows are opened; the second is put in front, then the focus moves to
// the first, and GetLastInputInfo must read the same tick before and after.
// Then the real path runs: the hook, a guard on the live clock, ownChange
// moving the focus back, and the next boundary, which must not hold. Run
// only on an idle session with ORCEL_TAKEOVER_FOCUS_LIVE=1; CI sets it on
// Windows. It injects one mouse move to the pointer's own position first,
// which is what lets a background process move the focus.
func TestFocusMoveLeavesTheLastInputTickLive(t *testing.T) {
	if os.Getenv("ORCEL_TAKEOVER_FOCUS_LIVE") != "1" {
		t.Skip("set ORCEL_TAKEOVER_FOCUS_LIVE=1 on an idle session to move the focus between two disposable windows")
	}
	if err := requireInteractiveStation(); err != nil {
		t.Fatalf("no interactive window station: %v", err)
	}
	first := launchNativeTestWindow(t)
	second := launchNativeTestWindow(t)
	var point struct{ X, Y int32 }
	if ok, _, _ := procGetCursorPos.Call(uintptr(unsafe.Pointer(&point))); ok == 0 {
		t.Fatal("GetCursorPos failed")
	}
	nx, ny := virtualScreenNormalizedPoint(int(point.X), int(point.Y))
	move := mouseEvent(mouseeventfMove|mouseeventfAbsolute|mouseeventfVirtualDesk, nx, ny, 0)
	tickBeforeMove, err := currentLastInputTick()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := sendInputs([]tagINPUT{move}); err != nil {
		t.Fatalf("inject: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	tickAfterMove, err := currentLastInputTick()
	if err != nil {
		t.Fatal(err)
	}
	// The tick is live: an injected move does move it, so an unmoved tick
	// across the focus move below means something.
	if tickAfterMove == tickBeforeMove {
		t.Fatal("the last-input tick did not move for an injected mouse move; the focus check below would prove nothing")
	}
	if _, err := focusBoundWindow(second.hwnd); err != nil {
		t.Fatalf("put the second window in front: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	before, err := currentLastInputTick()
	if err != nil {
		t.Fatal(err)
	}
	changed, err := focusBoundWindow(first.hwnd)
	if err != nil {
		t.Fatalf("move the focus to the first window: %v", err)
	}
	if !changed {
		t.Fatal("the first window was already in front: the focus did not move")
	}
	time.Sleep(100 * time.Millisecond)
	after, err := currentLastInputTick()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("moving the focus moved the last-input tick from %d to %d", before, after)
	}

	hook, err := startPersonInputHook()
	if err != nil {
		t.Fatalf("install the low-level hooks: %v", err)
	}
	defer hook.stop()
	seen, running := hook.counts()
	if !running {
		t.Fatal("the hook is not running")
	}
	baseline, err := currentLastInputTick()
	if err != nil {
		t.Fatal(err)
	}
	guard, err := newInputGuard(systemActivityClock{}, hook, baseline, seen)
	if err != nil {
		t.Fatal(err)
	}
	if err := guard.ownChange(func() (bool, error) { return focusBoundWindow(second.hwnd) }); err != nil {
		t.Fatalf("the focus move was held: %v", err)
	}
	if !guard.hasChanged() {
		t.Fatal("the guarded focus move did not move the focus")
	}
	time.Sleep(100 * time.Millisecond)
	if err := guard.check(); err != nil {
		t.Fatalf("the boundary after a focus move held: %v", err)
	}
}
