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
// refused. Every geometry read runs on a thread made per-monitor-aware-v2
// for its duration (physical pixels), and a desktop whose system DPI or any
// monitor is not at 96 DPI is refused until scaling is handled.

package main

import (
	"errors"
	"fmt"
	"math"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// IUIAutomation::ElementFromPoint, IUIAutomationExpandCollapsePattern
	// ::Expand and ::Collapse, DWMWA_EXTENDED_FRAME_BOUNDS,
	// MDT_EFFECTIVE_DPI, and the only DPI bounded execution maps points at.
	uiaSlotElementFromPoint    = 7
	expandCollapseSlotExpand   = 3
	expandCollapseSlotCollapse = 4
	dwmwaExtendedFrameBounds   = 9
	mdtEffectiveDPI            = 0
	unscaledDPI                = 96
)

var (
	shcore                           = windows.NewLazySystemDLL("shcore.dll")
	procGetDpiForMonitor             = shcore.NewProc("GetDpiForMonitor")
	procGetDpiForSystem              = user32.NewProc("GetDpiForSystem")
	procEnumDisplayMonitors          = user32.NewProc("EnumDisplayMonitors")
	procSetThreadDpiAwarenessContext = user32.NewProc("SetThreadDpiAwarenessContext")
)

// dpiAwarenessPerMonitorV2 is DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
// ((DPI_AWARENESS_CONTEXT)-4).
var dpiAwarenessPerMonitorV2 = ^uintptr(3)

// withPerMonitorAwareV2 runs fn on the current OS thread made
// per-monitor-aware-v2, and restores the thread's previous context
// afterwards. Every bounded-execution geometry read (the DPI checks,
// GetWindowRect, the DWM frame bounds, ElementFromPoint and the element's
// bounding rectangle) runs inside it, so they are all physical pixels: a
// DPI-unaware host would otherwise get virtualized (logical) values from some
// calls and physical values from others. If the context cannot be set, it
// refuses rather than read geometry in a mixed space. Only this thread's
// awareness changes, for the duration of fn; no system or process setting is
// touched.
func withPerMonitorAwareV2(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if procSetThreadDpiAwarenessContext.Find() != nil {
		return errors.New("SetThreadDpiAwarenessContext is unavailable; bounded execution does not read geometry without per-monitor DPI awareness")
	}
	previous, _, _ := procSetThreadDpiAwarenessContext.Call(dpiAwarenessPerMonitorV2)
	if previous == 0 {
		return errors.New("the thread could not be made per-monitor DPI aware; bounded execution does not read geometry without it")
	}
	defer procSetThreadDpiAwarenessContext.Call(previous)
	return fn()
}

// monitorDPIs collects the effective DPI of every display monitor during one
// EnumDisplayMonitors call. The caller holds the lock for the whole call; the
// callback runs synchronously on the caller's thread and does not lock.
var monitorDPIs struct {
	sync.Mutex
	values []uint32
	failed bool
}

var enumMonitorDPI = windows.NewCallback(func(monitor, hdc, rect, data uintptr) uintptr {
	var dpiX, dpiY uint32
	hr, _, _ := procGetDpiForMonitor.Call(monitor, mdtEffectiveDPI,
		uintptr(unsafe.Pointer(&dpiX)), uintptr(unsafe.Pointer(&dpiY)))
	if int32(hr) < 0 {
		monitorDPIs.failed = true
		return 0
	}
	monitorDPIs.values = append(monitorDPIs.values, dpiX, dpiY)
	return 1
})

// requireUnscaledDesktop refuses unless the system DPI and the effective DPI
// of every monitor are 96. It must run inside withPerMonitorAwareV2, where
// these reads are not virtualized. Scaled and mixed-DPI desktops stay
// refused until scaling is handled.
func requireUnscaledDesktop() error {
	if procGetDpiForSystem.Find() != nil || procGetDpiForMonitor.Find() != nil || procEnumDisplayMonitors.Find() != nil {
		return errors.New("the desktop DPI is unreadable")
	}
	if system, _, _ := procGetDpiForSystem.Call(); system != unscaledDPI {
		return fmt.Errorf("the system DPI is %d; bounded execution maps points only on a desktop at 96 DPI until scaling is handled", system)
	}
	monitorDPIs.Lock()
	defer monitorDPIs.Unlock()
	monitorDPIs.values = monitorDPIs.values[:0]
	monitorDPIs.failed = false
	ok, _, _ := procEnumDisplayMonitors.Call(0, 0, enumMonitorDPI, 0)
	if ok == 0 || monitorDPIs.failed || len(monitorDPIs.values) == 0 {
		return errors.New("the monitors' DPI is unreadable")
	}
	for _, dpi := range monitorDPIs.values {
		if dpi != unscaledDPI {
			return fmt.Errorf("a monitor is at %d DPI; bounded execution maps points only on a desktop at 96 DPI until scaling is handled", dpi)
		}
	}
	return nil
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
// the capture that produced a frame of this size. It refuses a scaled or
// mixed-DPI desktop and a frame whose size matches no capture origin of the
// window. It must run inside withPerMonitorAwareV2.
func frameOrigin(req hostRequest) (int, int, error) {
	if err := requireUnscaledDesktop(); err != nil {
		return 0, 0, err
	}
	hwnd := windows.HWND(uintptr(req.HWND))
	if bounds, ok := extendedFrameBounds(hwnd); ok &&
		int(bounds.Right-bounds.Left) == req.FrameWidth && int(bounds.Bottom-bounds.Top) == req.FrameHeight {
		return int(bounds.Left), int(bounds.Top), nil
	}
	rect, ok := getWindowRect(hwnd)
	if !ok {
		return 0, 0, errors.New("window geometry is unreadable")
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
// thread inside withPerMonitorAwareV2; the caller releases the element.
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
	// The smallest whole-pixel rectangle that covers the element.
	bounds := boundsFact{
		X:      int(math.Floor(left)) - originX,
		Y:      int(math.Floor(top)) - originY,
		Width:  int(math.Ceil(left+width) - math.Floor(left)),
		Height: int(math.Ceil(top+height) - math.Floor(top)),
	}
	if *req.X < bounds.X || *req.Y < bounds.Y || *req.X >= bounds.X+bounds.Width || *req.Y >= bounds.Y+bounds.Height {
		inside.release()
		return pointElement{}, errors.New("the element found at the point does not contain the point")
	}
	return pointElement{element: inside, bounds: bounds}, nil
}

// checkPointTarget refuses a point-bound semantic action unless the element
// at the point is, right now, the element the action names. Its geometry
// reads run per-monitor-aware-v2. Every refusal here, an unknown origin or a
// scaled desktop included, is reported by the caller as target_stale.
func checkPointTarget(req hostRequest, root uiaElement, walker unsafe.Pointer) error {
	return withPerMonitorAwareV2(func() error {
		originX, originY, err := frameOrigin(req)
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
	})
}

// nativeObserveAtPoint is the read-only point read: exactly one element, no
// children, with its bounding rectangle in frame coordinates. Its patterns
// add ExpandCollapse, which tree observation does not report, so orceld can
// choose the click's pattern. An unknown capture origin, a scaled or
// mixed-DPI desktop, or a thread that cannot be made per-monitor aware is
// capability_denied; an element that is not there is target_stale.
func nativeObserveAtPoint(req hostRequest) hostResponse {
	if _, _, err := validateBoundWindow(req); err != nil {
		return errorResponse(req.ID, err)
	}
	var fact elementFact
	var geometryErr, operationErr error
	err := uiaOnThread(func() {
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
		var at pointElement
		awareErr := withPerMonitorAwareV2(func() error {
			originX, originY, originErr := frameOrigin(req)
			if originErr != nil {
				geometryErr = originErr
				return nil
			}
			found, hitErr := boundPointElement(req, originX, originY, root, walker)
			if hitErr != nil {
				operationErr = hitErr
				return nil
			}
			at = found
			return nil
		})
		if awareErr != nil {
			geometryErr = awareErr
		}
		if geometryErr != nil || operationErr != nil {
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
	if geometryErr != nil {
		return failure(req.ID, "capability_denied", geometryErr.Error())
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
