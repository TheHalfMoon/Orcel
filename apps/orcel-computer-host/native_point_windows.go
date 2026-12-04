//go:build windows

// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0
//
// SG-000036 bounded execution on the Windows host. orceld's bounded click
// names a point of one capture frame of one exact bound window. The host
// never sends pointer input for it: before the approval it reads the one
// element at that point (observe_window with x, y and the frame size), and
// the approved click is a point-bound semantic_action that performs the
// approved UIA pattern on the approved element only while the element at
// the point is still that element, inside the bound window and its process.
//
// The point is mapped to the screen with the origin of the capture that
// produced the frame: a Windows Graphics Capture frame covers the window's
// DWM extended frame bounds (no invisible resize border); a PrintWindow or
// GDI frame covers GetWindowRect. A frame whose size matches neither is
// refused. A display that is not at 96 DPI is refused until scaling is
// handled, so screen, capture and UIA coordinates are all the same pixels.

package main

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// IUIAutomation::ElementFromPoint, IUIAutomationExpandCollapsePattern
	// ::Expand and ::Collapse, DWMWA_EXTENDED_FRAME_BOUNDS,
	// MONITOR_DEFAULTTONEAREST, MDT_EFFECTIVE_DPI, and the only DPI bounded
	// execution maps points at.
	uiaSlotElementFromPoint    = 7
	expandCollapseSlotExpand   = 3
	expandCollapseSlotCollapse = 4
	dwmwaExtendedFrameBounds   = 9
	monitorDefaultToNearest    = 2
	mdtEffectiveDPI            = 0
	unscaledDPI                = 96
)

var (
	shcore                           = windows.NewLazySystemDLL("shcore.dll")
	procGetDpiForMonitor             = shcore.NewProc("GetDpiForMonitor")
	procMonitorFromWindow            = user32.NewProc("MonitorFromWindow")
	procSetThreadDpiAwarenessContext = user32.NewProc("SetThreadDpiAwarenessContext")
)

// dpiAwarenessPerMonitorV2 is DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
// ((DPI_AWARENESS_CONTEXT)-4).
var dpiAwarenessPerMonitorV2 = ^uintptr(3)

// monitorDPI reads the effective DPI of the monitor the window is on. The
// calling thread is made per-monitor aware for the read (and restored), so
// a DPI-unaware host is not told 96 on a scaled display. Only this thread's
// awareness changes; no system or process setting is touched.
func monitorDPI(hwnd windows.HWND) (int, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if procSetThreadDpiAwarenessContext.Find() == nil {
		previous, _, _ := procSetThreadDpiAwarenessContext.Call(dpiAwarenessPerMonitorV2)
		if previous != 0 {
			defer procSetThreadDpiAwarenessContext.Call(previous)
		}
	}
	monitor, _, _ := procMonitorFromWindow.Call(uintptr(hwnd), monitorDefaultToNearest)
	if monitor == 0 {
		return 0, errors.New("the window's monitor is unreadable")
	}
	if procGetDpiForMonitor.Find() != nil {
		return 0, errors.New("the monitor DPI is unreadable")
	}
	var dpiX, dpiY uint32
	hr, _, _ := procGetDpiForMonitor.Call(monitor, mdtEffectiveDPI,
		uintptr(unsafe.Pointer(&dpiX)), uintptr(unsafe.Pointer(&dpiY)))
	if int32(hr) < 0 {
		return 0, fmt.Errorf("GetDpiForMonitor failed: 0x%08x", uint32(hr))
	}
	return int(dpiX), nil
}

// extendedFrameBounds reads the window's DWM extended frame bounds, the
// rectangle a Windows Graphics Capture frame of the window covers.
func extendedFrameBounds(hwnd windows.HWND) (windowRect, bool) {
	var rect windowRect
	hr, _, _ := procDwmGetWindowAttribute.Call(uintptr(hwnd), dwmwaExtendedFrameBounds,
		uintptr(unsafe.Pointer(&rect)), unsafe.Sizeof(rect))
	return rect, int32(hr) >= 0
}

// frameOrigin is the screen position of the frame's (0, 0): the origin of
// the capture that produced a frame of this size. It refuses a scaled
// display and a frame whose size matches no capture origin of the window.
func frameOrigin(req hostRequest, rect windowRect) (int, int, error) {
	hwnd := windows.HWND(uintptr(req.HWND))
	dpi, err := monitorDPI(hwnd)
	if err != nil {
		return 0, 0, err
	}
	if dpi != unscaledDPI {
		return 0, 0, fmt.Errorf("the window's display is at %d DPI; bounded execution maps points only at 96 DPI until scaling is handled", dpi)
	}
	if bounds, ok := extendedFrameBounds(hwnd); ok &&
		int(bounds.Right-bounds.Left) == req.FrameWidth && int(bounds.Bottom-bounds.Top) == req.FrameHeight {
		return int(bounds.Left), int(bounds.Top), nil
	}
	if int(rect.Right-rect.Left) == req.FrameWidth && int(rect.Bottom-rect.Top) == req.FrameHeight {
		return int(rect.Left), int(rect.Top), nil
	}
	return 0, 0, errors.New("the frame size matches neither the window's DWM frame bounds (a WGC capture) nor its window rectangle (a PrintWindow or GDI capture); the capture origin is unknown, so the point is not mapped")
}

// uiaElementFromPoint hit-tests one screen point. ElementFromPoint takes a
// POINT by value; on a 64-bit host it travels in one register, x in the low
// half. A 32-bit host refuses rather than guess its calling convention.
func uiaElementFromPoint(x, y int) (uiaElement, error) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return uiaElement{}, errors.New("ElementFromPoint is wired for 64-bit hosts only")
	}
	packed := uint64(uint32(int32(x))) | uint64(uint32(int32(y)))<<32
	var out unsafe.Pointer
	hr, _, _ := vtableCall(uiaClientPtr, uiaSlotElementFromPoint,
		uintptr(packed), uintptr(unsafe.Pointer(&out)))
	if int32(hr) < 0 || out == nil {
		return uiaElement{}, fmt.Errorf("ElementFromPoint failed: 0x%08x", uint32(hr))
	}
	return uiaElement{out}, nil
}

// pointElement is the element at a frame point, found inside the bound
// window, with its bounding rectangle in frame coordinates.
type pointElement struct {
	element uiaElement
	bounds  boundsFact
}

// boundPointElement returns the element at the frame point of the bound
// window. The hit-test result is used only to name the element: the element
// returned is the one found by that runtime id inside the bound window's own
// tree, of the bound process, whose bounding rectangle contains the point.
// An overlapping window, a popup of another process, or an element whose
// rectangle does not contain the point is refused. It runs on the UIA
// thread; the caller releases the element.
func boundPointElement(req hostRequest, originX, originY int, root uiaElement, walker unsafe.Pointer) (pointElement, error) {
	if req.X == nil || req.Y == nil || req.ExpectedPID == nil {
		return pointElement{}, errors.New("a point read needs a point and an exact window binding")
	}
	screenX, screenY := originX+*req.X, originY+*req.Y
	hit, err := uiaElementFromPoint(screenX, screenY)
	if err != nil {
		return pointElement{}, err
	}
	key := hit.runtimeIdKey()
	hit.release()
	if key == "" {
		return pointElement{}, errors.New("the element at the point has no UI Automation runtime id")
	}
	remaining := maxRootSearchNodes
	inside, found := findElementByRuntimeID(root, walker, key, 0, &remaining)
	if !found {
		return pointElement{}, errors.New("the element at the point is not inside the bound window")
	}
	if inside.processId() != int32(*req.ExpectedPID) {
		inside.release()
		return pointElement{}, errors.New("the element at the point belongs to another process; the bound window is covered or gone")
	}
	left, top, width, height, ok := inside.boundingRect()
	if !ok || width <= 0 || height <= 0 {
		inside.release()
		return pointElement{}, errors.New("the element at the point has no readable bounding rectangle")
	}
	bounds := boundsFact{
		X:      int(math.Floor(left)) - originX,
		Y:      int(math.Floor(top)) - originY,
		Width:  int(math.Ceil(width)),
		Height: int(math.Ceil(height)),
	}
	if *req.X < bounds.X || *req.Y < bounds.Y || *req.X >= bounds.X+bounds.Width || *req.Y >= bounds.Y+bounds.Height {
		inside.release()
		return pointElement{}, errors.New("the element found at the point does not contain the point")
	}
	return pointElement{element: inside, bounds: bounds}, nil
}

// checkPointTarget refuses a point-bound semantic action unless the element
// at the point is, right now, the element the action names.
func checkPointTarget(req hostRequest, rect windowRect, root uiaElement, walker unsafe.Pointer) error {
	originX, originY, err := frameOrigin(req, rect)
	if err != nil {
		return err
	}
	at, err := boundPointElement(req, originX, originY, root, walker)
	if err != nil {
		return err
	}
	defer at.element.release()
	if at.element.runtimeIdKey() != req.ElementRuntimeID {
		return errors.New("the element at the approved point is no longer the approved element; it is stale")
	}
	return nil
}

// nativeObserveAtPoint is the read-only point read: exactly one element, no
// children, with its bounding rectangle in frame coordinates. Its patterns
// add ExpandCollapse, which tree observation does not report, so orceld can
// choose the click's pattern.
func nativeObserveAtPoint(req hostRequest) hostResponse {
	_, rect, err := validateBoundWindow(req)
	if err != nil {
		return errorResponse(req.ID, err)
	}
	originX, originY, err := frameOrigin(req, rect)
	if err != nil {
		return failure(req.ID, "capability_denied", err.Error())
	}
	var fact elementFact
	var operationErr error
	err = uiaOnThread(func() {
		root, bindErr := uiaElementFromHandle(int64(req.HWND))
		if bindErr != nil {
			operationErr = bindErr
			return
		}
		defer root.release()
		walker, walkerErr := uiaRawViewWalker()
		if walkerErr != nil {
			operationErr = walkerErr
			return
		}
		defer oleRelease(walker)
		at, hitErr := boundPointElement(req, originX, originY, root, walker)
		if hitErr != nil {
			operationErr = hitErr
			return
		}
		defer at.element.release()
		remaining := 1
		fact = observeUIAElement(at.element, walker, 0, 0, &remaining)
		if at.element.patternAvailable(uiaPropIsExpandCollapseAvailable) {
			fact.Patterns = append(fact.Patterns, "ExpandCollapse")
		}
		bounds := at.bounds
		fact.Bounds = &bounds
	})
	if err != nil {
		return failure(req.ID, "provider_unavailable", err.Error())
	}
	if operationErr != nil {
		return failure(req.ID, "target_stale", operationErr.Error())
	}
	resp := success(req.ID)
	resp.Elements = []elementFact{fact}
	return resp
}

// semanticExpandCollapse expands a collapsed (or partly expanded) element
// and collapses an expanded one, as a click on it would. A leaf node is
// refused.
func semanticExpandCollapse(element uiaElement) error {
	pattern := element.currentPattern(uiaPatternExpand)
	if pattern == nil {
		return errors.New("element does not support ExpandCollapsePattern")
	}
	defer oleRelease(pattern)
	var state int32
	if hr, _, _ := vtableCall(pattern, expandCollapseSlotState, uintptr(unsafe.Pointer(&state))); int32(hr) < 0 {
		return fmt.Errorf("ExpandCollapsePattern state is unreadable: 0x%08x", uint32(hr))
	}
	// ExpandCollapseState: 0 Collapsed, 1 Expanded, 2 PartiallyExpanded,
	// 3 LeafNode.
	slot := expandCollapseSlotExpand
	switch state {
	case 0, 2:
	case 1:
		slot = expandCollapseSlotCollapse
	default:
		return errors.New("element is a leaf node; ExpandCollapsePattern has nothing to do")
	}
	if hr, _, _ := vtableCall(pattern, slot); int32(hr) < 0 {
		return fmt.Errorf("ExpandCollapsePattern call failed: 0x%08x", uint32(hr))
	}
	return nil
}
