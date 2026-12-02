//go:build windows

// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0
//
// The Windows readers of the three-second rule (user_activity.go): the
// system tick, the session's last-input tick, and a low-level keyboard and
// mouse hook that tells the person's events from Orcel's own.
//
// The hook needs no elevation and changes no setting: WH_KEYBOARD_LL and
// WH_MOUSE_LL observe the input of the caller's desktop and pass every event
// on unchanged. It runs only inside a one-shot input worker, from before the
// hold until the worker returns. Its callback only counts; it never blocks,
// filters or rewrites an event.

package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	whKeyboardLL  = 13
	whMouseLL     = 14
	hcAction      = 0
	llkhfInjected = 0x00000010
	llmhfInjected = 0x00000001
	wmQuit        = 0x0012
	pmNoRemove    = 0x0000
)

var (
	procSetWindowsHookEx    = user32.NewProc("SetWindowsHookExW")
	procUnhookWindowsHookEx = user32.NewProc("UnhookWindowsHookEx")
	procCallNextHookEx      = user32.NewProc("CallNextHookEx")
	procGetMessage          = user32.NewProc("GetMessageW")
	procPeekMessage         = user32.NewProc("PeekMessageW")
	procPostThreadMessage   = user32.NewProc("PostThreadMessageW")
	procGetTickCount64      = kernel32.NewProc("GetTickCount64")
)

// orcelInputMarker is this process's random, non-zero dwExtraInfo for every
// event it injects. Only an injected event carrying it is Orcel's own.
var orcelInputMarker = func() uintptr {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// No marker: every injected event then counts as the person's
		// (isPersonEvent), which only holds more.
		return 0
	}
	return markerFromRandom(binary.LittleEndian.Uint64(raw[:]))
}()

// The hook reads only an event's flags (injected or not) and dwExtraInfo
// (Orcel's marker or not), and only counts. Which key, the scan code, the
// pointer position and the wheel data are blank fields: they keep the C
// layout and cannot be read, so nothing about what the person typed or
// where they pointed is stored, logged or forwarded.
type kbdLLHookStruct struct {
	_           uint32 // vkCode
	_           uint32 // scanCode
	flags       uint32
	_           uint32 // time
	dwExtraInfo uintptr
}

type msLLHookStruct struct {
	_           int32  // pt.x
	_           int32  // pt.y
	_           uint32 // mouseData
	flags       uint32
	_           uint32 // time
	dwExtraInfo uintptr
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	ptX     int32
	ptY     int32
	private uint32
}

// systemActivityClock reads the live system.
type systemActivityClock struct{}

func (systemActivityClock) nowTick() (uint32, error) {
	ticks, _, _ := procGetTickCount64.Call()
	return uint32(ticks), nil
}

func (systemActivityClock) lastInputTick() (uint32, error) {
	return currentLastInputTick()
}

func (systemActivityClock) sleep(ms uint32) { sleepMs(int(ms)) }

// personInputHook counts the person's events while it runs. One per process:
// the hook callbacks are process-wide.
type personInputHook struct {
	threadID uint32
	done     chan struct{}
	stopped  atomic.Bool
}

var (
	personEvents   atomic.Uint64
	// personKinds splits personEvents into four counts, for the hold
	// message only: keyboard or mouse, and not injected or injected
	// without Orcel's marker. Nothing else about an event is kept.
	personKinds [4]atomic.Uint64
	hookRunning    atomic.Bool
	hookCallbacks  sync.Once
	keyboardHookCB uintptr
	mouseHookCB    uintptr
	hookMu         sync.Mutex
)

// countPersonEvent counts one of the person's events. base is 0 for the
// keyboard hook and 2 for the mouse hook.
func countPersonEvent(base int, injected bool) {
	personEvents.Add(1)
	if injected {
		base++
	}
	personKinds[base].Add(1)
}

// describePersonEvents is the four counts, for a hold message.
func describePersonEvents() string {
	return fmt.Sprintf("input hook counts: keyboard %d not injected, %d injected by another program; mouse %d not injected, %d injected by another program",
		personKinds[0].Load(), personKinds[1].Load(), personKinds[2].Load(), personKinds[3].Load())
}

func makeHookCallbacks() {
	keyboardHookCB = windows.NewCallback(func(code, wParam, lParam uintptr) uintptr {
		if int32(code) == hcAction && lParam != 0 {
			event := *(**kbdLLHookStruct)(unsafe.Pointer(&lParam))
			injected := event.flags&llkhfInjected != 0
			if isPersonEvent(injected, event.dwExtraInfo, orcelInputMarker) {
				countPersonEvent(0, injected)
			}
		}
		next, _, _ := procCallNextHookEx.Call(0, code, wParam, lParam)
		return next
	})
	mouseHookCB = windows.NewCallback(func(code, wParam, lParam uintptr) uintptr {
		if int32(code) == hcAction && lParam != 0 {
			event := *(**msLLHookStruct)(unsafe.Pointer(&lParam))
			injected := event.flags&llmhfInjected != 0
			if isPersonEvent(injected, event.dwExtraInfo, orcelInputMarker) {
				countPersonEvent(2, injected)
			}
		}
		next, _, _ := procCallNextHookEx.Call(0, code, wParam, lParam)
		return next
	})
}

// startPersonInputHook installs the hooks on a dedicated, locked OS thread
// that pumps its message queue, as low-level hooks require. It returns once
// both hooks are installed, or the error that prevented it.
func startPersonInputHook() (*personInputHook, error) {
	hookMu.Lock()
	defer hookMu.Unlock()
	if hookRunning.Load() {
		return nil, errors.New("an input hook is already running in this process")
	}
	hookCallbacks.Do(makeHookCallbacks)
	hook := &personInputHook{done: make(chan struct{})}
	ready := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(hook.done)
		hook.threadID = windows.GetCurrentThreadId()
		var msg winMsg
		// Creates this thread's message queue before anyone posts to it.
		_, _, _ = procPeekMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, pmNoRemove)
		var module windows.Handle
		if err := windows.GetModuleHandleEx(0, nil, &module); err != nil {
			ready <- err
			return
		}
		keyboard, _, keyboardErr := procSetWindowsHookEx.Call(whKeyboardLL, keyboardHookCB, uintptr(module), 0)
		if keyboard == 0 {
			ready <- errors.Join(errors.New("the low-level keyboard hook could not be installed"), keyboardErr)
			return
		}
		defer procUnhookWindowsHookEx.Call(keyboard)
		mouse, _, mouseErr := procSetWindowsHookEx.Call(whMouseLL, mouseHookCB, uintptr(module), 0)
		if mouse == 0 {
			ready <- errors.Join(errors.New("the low-level mouse hook could not be installed"), mouseErr)
			return
		}
		defer procUnhookWindowsHookEx.Call(mouse)
		personEvents.Store(0)
		for i := range personKinds {
			personKinds[i].Store(0)
		}
		hookRunning.Store(true)
		defer hookRunning.Store(false)
		ready <- nil
		for {
			got, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
			if int32(got) <= 0 {
				return
			}
		}
	}()
	if err := <-ready; err != nil {
		<-hook.done
		return nil, err
	}
	return hook, nil
}

// realInputSeen is the number of the person's events since the hook started,
// and false once it has stopped.
func (h *personInputHook) realInputSeen() (uint64, bool) {
	if h == nil || h.stopped.Load() || !hookRunning.Load() {
		return 0, false
	}
	return personEvents.Load(), true
}

// stop removes the hooks and ends the pumping thread.
func (h *personInputHook) stop() {
	if h == nil || h.stopped.Swap(true) {
		return
	}
	// The worker exits right after this; a quit message that cannot be
	// posted only leaves the hooks until the process ends with it.
	for attempt := 0; attempt < 10; attempt++ {
		_, _, _ = procPostThreadMessage.Call(uintptr(h.threadID), wmQuit, 0, 0)
		select {
		case <-h.done:
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// workerOwnInputRecord reads the record the supervisor passed in.
func workerOwnInputRecord() *ownInputRecord {
	value, ok := os.LookupEnv(ownInputEnv)
	if !ok {
		return nil
	}
	return parseOwnInput(value)
}
