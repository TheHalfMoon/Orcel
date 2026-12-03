//go:build windows

// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0
//
// SG-000036 bounded execution on the Windows host. orceld's bounded click
// names a window-relative point of one exact bound window. The host never
// sends pointer input for it: before the approval it reads the one element
// at that point (observe_window with x and y), and the approved click is a
// point-bound semantic_action that performs the approved UIA pattern on the
// approved element only while the element at the point is still that
// element, inside the bound window and its process.

package main

import (
	"errors"
	"fmt"
	"unsafe"
)

const (
	// IUIAutomation::ElementFromPoint.
	uiaSlotElementFromPoint = 7

	// IUIAutomationExpandCollapsePattern::Expand and ::Collapse.
	expandCollapseSlotExpand   = 3
	expandCollapseSlotCollapse = 4
)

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

// boundPointElement returns the element at the window-relative point of the
// bound window, only when it belongs to the bound process and lies inside
// the bound window's own UIA tree (an overlapping window or a popup of
// another process at the same point is refused). It runs on the UIA thread;
// the caller releases the element.
func boundPointElement(req hostRequest, rect windowRect, root uiaElement, walker unsafe.Pointer) (uiaElement, error) {
	if req.X == nil || req.Y == nil || req.ExpectedPID == nil {
		return uiaElement{}, errors.New("a point read needs a point and an exact window binding")
	}
	screenX, screenY, err := windowRelativePoint(rect, *req.X, *req.Y)
	if err != nil {
		return uiaElement{}, err
	}
	hit, err := uiaElementFromPoint(screenX, screenY)
	if err != nil {
		return uiaElement{}, err
	}
	if hit.processId() != int32(*req.ExpectedPID) {
		hit.release()
		return uiaElement{}, errors.New("the element at the point belongs to another process; the bound window is covered or gone")
	}
	key := hit.runtimeIdKey()
	if key == "" {
		hit.release()
		return uiaElement{}, errors.New("the element at the point has no UI Automation runtime id")
	}
	remaining := maxRootSearchNodes
	inside, found := findElementByRuntimeID(root, walker, key, 0, &remaining)
	if !found {
		hit.release()
		return uiaElement{}, errors.New("the element at the point is not inside the bound window")
	}
	inside.release()
	return hit, nil
}

// checkPointTarget refuses a point-bound semantic action unless the element
// at the point is, right now, the element the action names.
func checkPointTarget(req hostRequest, rect windowRect, root uiaElement, walker unsafe.Pointer) error {
	hit, err := boundPointElement(req, rect, root, walker)
	if err != nil {
		return err
	}
	defer hit.release()
	if hit.runtimeIdKey() != req.ElementRuntimeID {
		return errors.New("the element at the approved point is no longer the approved element; it is stale")
	}
	return nil
}

// nativeObserveAtPoint is the read-only point read: exactly one element and
// no children. Its patterns add ExpandCollapse, which tree observation does
// not report, so orceld can choose the click's pattern.
func nativeObserveAtPoint(req hostRequest) hostResponse {
	_, rect, err := validateBoundWindow(req)
	if err != nil {
		return errorResponse(req.ID, err)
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
		hit, hitErr := boundPointElement(req, rect, root, walker)
		if hitErr != nil {
			operationErr = hitErr
			return
		}
		defer hit.release()
		remaining := 1
		fact = observeUIAElement(hit, walker, 0, 0, &remaining)
		if hit.patternAvailable(uiaPropIsExpandCollapseAvailable) {
			fact.Patterns = append(fact.Patterns, "ExpandCollapse")
		}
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
