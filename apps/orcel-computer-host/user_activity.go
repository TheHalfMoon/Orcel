// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0
//
// The three-second manual-intervention rule for desktop input: the agent
// never competes with the person for the keyboard or pointer. Manual input
// pauses agent input until the person has been quiet for userQuietMS.
//
// This file is the platform-free part, so its rules run on every OS. The
// Windows readers (GetTickCount64, GetLastInputInfo, a low-level input hook)
// live in user_activity_windows.go. The design is the browser takeover
// state machine's (crates/orcel-browser-session/src/machine.rs): time comes
// from the caller, nothing here sleeps on its own clock, instants rather
// than timers end a hold, and every human event restarts the quiet period.
//
// How the person's input is told apart from Orcel's own:
//
//   - Before a worker starts, the only record is the system's last-input
//     tick (GetLastInputInfo), which Orcel's own SendInput also moves. The
//     supervisor keeps an ownInputRecord: the last-input tick that Orcel's
//     previous input left, and the person's last input before it. When the
//     live tick is still exactly Orcel's own, the person has not touched
//     anything since, and the quiet period runs from their earlier input.
//     Any other tick is treated as the person's.
//   - While a worker holds and delivers, a low-level keyboard and mouse hook
//     sees every event. Orcel marks its own events (dwExtraInfo carries a
//     per-process random marker). The hook counts three kinds: events that
//     were not injected (hardware), events injected without the marker
//     (another program, or the system), and Orcel's own marked events.
//     The first two are the person's.
//   - Orcel's own marked events are also the hook's liveness canary: before
//     each boundary the hook must have seen every event Orcel sent, or the
//     hook is treated as gone and the input is held. Windows can remove a
//     low-level hook without telling its owner.
//   - Between delivery calls the last-input tick must also be either the
//     baseline or inside the window of Orcel's own call. During continuous
//     delivery these windows overlap, so this check backs the hook up but
//     does not replace it; the canary is what proves the hook is working.
//
// Fail safe: a tick that cannot be read, a hook that cannot be installed or
// stops seeing Orcel's own events, means the person's activity cannot be
// determined, and the input is held (user_active) instead of sent.

package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// userQuietMS is how long the person must have been idle before agent
// input is sent. It is crates/orcel-browser-session/src/machine.rs QUIET_MS,
// the single source of truth; TestUserQuietPeriodIsTheBrowserTakeoverQuiet
// fails if the two ever differ.
const userQuietMS uint32 = 3_000

// userActiveCode is the typed execution state for a hold: the person is
// using the computer, and nothing was sent.
const userActiveCode = "user_active"

// ownEventLeadMS and ownEventTrailMS are how far from Orcel's own delivery
// call its event's last-input tick may lie: one GetTickCount quantum (about
// 16 ms) on either side, plus the time the raw input thread may take to
// process an injected event after SendInput returned.
const ownEventLeadMS uint32 = 32

const ownEventTrailMS uint32 = 64

// focusSettleMS is how long after Orcel moved the focus the system may
// still deliver the events that activation itself injects.
const focusSettleMS uint32 = 50

// hookLivenessWaitMS bounds how long a boundary waits for the hook to report
// Orcel's own events, in hookLivenessStepMS steps.
const hookLivenessWaitMS uint32 = 200

const hookLivenessStepMS uint32 = 5

// maxHoldRounds bounds the hold wait. Each round waits out the remaining
// quiet time; a sleep that returns early (timer resolution) gets another.
const maxHoldRounds = 4

// ownInputEnv carries the supervisor's ownInputRecord to an input worker.
// The worker's environment is scrubbed and built by the supervisor, so a
// caller cannot set it.
const ownInputEnv = "ORCEL_HOST_OWN_INPUT"

// activityClock is the time and last-input source of the hold.
type activityClock interface {
	// nowTick is the system tick count in milliseconds (wraps).
	nowTick() (uint32, error)
	// lastInputTick is the tick of the latest keyboard or pointer event of
	// the session, the person's or anyone's injected one.
	lastInputTick() (uint32, error)
	sleep(ms uint32)
}

// hookCounts is what the low-level hook has counted since it started. It
// holds counts only: nothing about any event's content.
type hookCounts struct {
	// hardware is events that were not injected: the person's.
	hardware uint64
	// foreign is events injected without Orcel's marker: another program
	// or the system. Treated as the person's.
	foreign uint64
	// own is Orcel's own marked events: the hook's liveness canary.
	own uint64
}

// realInputDetector is the low-level hook as the rules see it.
type realInputDetector interface {
	// counts is what the hook has counted so far, and false when it is not
	// running (nothing can be said).
	counts() (hookCounts, bool)
}

// ownInputRecord is what the supervisor remembers about Orcel's last input.
type ownInputRecord struct {
	// OwnTick is the last-input tick Orcel's own final event left.
	OwnTick uint32 `json:"own_tick"`
	// UserTick is the person's latest input before that delivery.
	UserTick uint32 `json:"user_tick"`
}

// userActiveError is a hold: the person is active, or their activity cannot
// be determined.
type userActiveError struct{ message string }

func (e *userActiveError) Error() string { return e.message }

func userActive(format string, args ...any) error {
	return &userActiveError{message: fmt.Sprintf(format, args...)}
}

func isUserActive(err error) bool {
	var held *userActiveError
	return errors.As(err, &held)
}

// touchPenSignatureMask and touchPenSignature are the dwExtraInfo pattern
// Windows gives mouse messages synthesized from touch and pen input
// (MI_WP_SIGNATURE). Orcel's marker never matches it.
const touchPenSignatureMask uint32 = 0xFFFFFF00

const touchPenSignature uint32 = 0xFF515700

// markerFromRandom makes Orcel's dwExtraInfo marker from random bits: 31
// bits, never zero, and with bit 31 clear, so it can never carry the touch
// and pen signature. It fits 32 bits because Windows carries only the low
// 32 bits of an injected mouse event's dwExtraInfo to the low-level hook
// (the first real run saw Orcel's own pointer events arrive without the
// 64-bit marker, while keyboard events kept it).
func markerFromRandom(raw uint64) uintptr {
	value := uintptr(uint32(raw) & 0x7FFFFFFF)
	if value == 0 {
		value = 1
	}
	return value
}

// isOwnEvent reports whether an event the hook saw is Orcel's own: injected
// and carrying Orcel's marker, compared on the low 32 bits, the part every
// input path carries.
func isOwnEvent(injected bool, extraInfo, marker uintptr) bool {
	return injected && marker != 0 && uint32(extraInfo) == uint32(marker)
}

// isPersonEvent is the opposite of isOwnEvent: hardware input, and input
// another program or the system injected, are the person's.
func isPersonEvent(injected bool, extraInfo, marker uintptr) bool {
	return !isOwnEvent(injected, extraInfo, marker)
}

// userLastInput is the tick of the person's latest input, given the live
// last-input tick and the record of Orcel's own last event. A live tick
// that is exactly Orcel's own means nobody touched anything since.
func userLastInput(live uint32, record *ownInputRecord) uint32 {
	if record != nil && live == record.OwnTick {
		return record.UserTick
	}
	return live
}

// isFutureTick reports a last input later than now, which cannot be
// measured (a tick more than 24.8 days old reads the same way).
func isFutureTick(now, userLast uint32) bool {
	return int32(now-userLast) < 0
}

// quietRemainingMS is how much longer the person must stay idle. now and
// userLast are on the same wrapping millisecond clock. A last input later
// than now holds the whole period, as in the native host.
func quietRemainingMS(now, userLast uint32) uint32 {
	if isFutureTick(now, userLast) {
		return userQuietMS
	}
	idle := now - userLast
	if idle >= userQuietMS {
		return 0
	}
	return userQuietMS - idle
}

// withinOwnCall reports whether a last-input tick lies inside the window of
// one of Orcel's own calls, started at start and returned at end.
func withinOwnCall(tick, start, end uint32) bool {
	from := start - ownEventLeadMS
	span := (end - from) + ownEventTrailMS
	return tick-from <= span
}

// awaitUserQuiet holds agent input until the person has been idle for
// userQuietMS. expected is the last-input tick orceld read right after the
// approval; any later input is the person acting after it, and the input is
// not sent. It returns the baseline the delivery is held to, the tick of the
// person's latest input, and the hook's counts the hold ended on.
func awaitUserQuiet(clock activityClock, detector realInputDetector, expected uint32, record *ownInputRecord) (baseline, userLast uint32, seen hookCounts, err error) {
	seen, running := detector.counts()
	if !running {
		return 0, 0, seen, userActive("the person's keyboard and pointer activity cannot be observed, so the input is held and was not sent")
	}
	live, readErr := clock.lastInputTick()
	if readErr != nil {
		return 0, 0, seen, userActive("the last-input time is unreadable (%v), so the person is treated as active and the input was not sent", readErr)
	}
	if live != expected {
		return 0, 0, seen, userActive("the person used the keyboard or pointer after the input was approved, so it was not sent; ask again once they have been idle for %d ms", userQuietMS)
	}
	userLast = userLastInput(live, record)
	for round := 0; round < maxHoldRounds; round++ {
		now, clockErr := clock.nowTick()
		if clockErr != nil {
			return 0, 0, seen, userActive("the clock is unreadable (%v), so the person is treated as active and the input was not sent", clockErr)
		}
		if isFutureTick(now, userLast) {
			return 0, 0, seen, userActive("the last-input time is later than the clock, so the person is treated as active and the input was not sent")
		}
		remaining := quietRemainingMS(now, userLast)
		if remaining == 0 {
			return live, userLast, seen, nil
		}
		clock.sleep(remaining)
		again, readErr := clock.lastInputTick()
		if readErr != nil {
			return 0, 0, seen, userActive("the last-input time is unreadable (%v), so the person is treated as active and the input was not sent", readErr)
		}
		if again != live {
			return 0, 0, seen, userActive("the person is using the keyboard or pointer, so the input was held and not sent; try again once they have been idle for %d ms", userQuietMS)
		}
		after, ok := detector.counts()
		if !ok || after.hardware != seen.hardware || after.foreign != seen.foreign {
			return 0, 0, seen, userActive("the person is using the keyboard or pointer, so the input was held and not sent; try again once they have been idle for %d ms", userQuietMS)
		}
		seen = after
	}
	return 0, 0, seen, userActive("the person did not stay idle for %d ms, so the input was held and not sent", userQuietMS)
}

// inputGuard checks every boundary of one input action. Nothing is sent
// unless the person is still idle and the hook is still working; the first
// sign of the person ends the action before its next call.
type inputGuard struct {
	clock    activityClock
	detector realInputDetector

	// seen is the hook's counts accounted for: the person's events must
	// not grow past it, and own is the canary's starting point.
	seen hookCounts

	// ownSent is how many events Orcel has sent since seen.own.
	ownSent uint64

	// baseline is the last-input tick that is accounted for: the person's
	// tick the hold ended on, then the tick Orcel's own last call left.
	baseline uint32

	// lastStart and lastEnd bound Orcel's previous delivery call or focus
	// change; ownWindow is set once there is one.
	lastStart uint32
	lastEnd   uint32
	ownWindow bool

	// calls counts the delivery calls made; changed is set once Orcel
	// moved the focus; held is set once the person was seen, and nothing
	// more is sent after it.
	calls   int
	changed bool
	held    bool
}

// markChanged records that Orcel changed the person's screen (it moved the
// focus) without an injection call.
func (g *inputGuard) markChanged() { g.changed = true }

// hasChanged reports whether this action changed anything yet: a stop after
// that is outcome_unknown, never user_active.
func (g *inputGuard) hasChanged() bool { return g.calls > 0 || g.changed }

// newInputGuard starts the boundary checks from the counts the hold ended on.
func newInputGuard(clock activityClock, detector realInputDetector, baseline uint32, seen hookCounts) (*inputGuard, error) {
	if _, running := detector.counts(); !running {
		return nil, userActive("the person's keyboard and pointer activity cannot be observed, so the input is held and was not sent")
	}
	return &inputGuard{clock: clock, detector: detector, seen: seen, baseline: baseline}, nil
}

// personSeen reports whether the hook saw any of the person's events past
// what is accounted for.
func (g *inputGuard) personSeen(counts hookCounts) bool {
	return counts.hardware != g.seen.hardware || counts.foreign != g.seen.foreign
}

// check is the boundary before a call: the hook is running and saw none of
// the person's events, it has seen every event Orcel sent (waiting a bounded
// time for it), and the last-input tick is the baseline or was left by
// Orcel's previous call.
func (g *inputGuard) check() error {
	if g.held {
		return userActive("the person took over the keyboard or pointer, so the rest of the input was not sent")
	}
	counts, running := g.detector.counts()
	if !running {
		g.held = true
		return userActive("the person's keyboard and pointer activity can no longer be observed, so the rest of the input was not sent")
	}
	want := g.seen.own + g.ownSent
	for waited := uint32(0); counts.own < want && waited < hookLivenessWaitMS; waited += hookLivenessStepMS {
		g.clock.sleep(hookLivenessStepMS)
		counts, running = g.detector.counts()
		if !running {
			break
		}
	}
	if g.personSeen(counts) {
		g.held = true
		return userActive("the person took over the keyboard or pointer (seen by the input hook), so the rest of the input was not sent")
	}
	if !running || counts.own < want {
		g.held = true
		return userActive("the input hook stopped seeing Orcel's own input, so the person's activity cannot be determined and the rest of the input was not sent")
	}
	live, err := g.clock.lastInputTick()
	if err != nil {
		g.held = true
		return userActive("the last-input time is unreadable (%v), so the rest of the input was not sent", err)
	}
	if live == g.baseline || (g.ownWindow && withinOwnCall(live, g.lastStart, g.lastEnd)) {
		g.baseline = live
		return nil
	}
	g.held = true
	return userActive("the person took over the keyboard or pointer (the last-input time moved), so the rest of the input was not sent")
}

// ownChange runs one of Orcel's own non-injecting changes (moving the
// focus) at a guarded boundary. Activating a window can make the system
// inject events of its own and move the last-input time. Only those are
// absorbed: an injected event without Orcel's marker during the call and a
// short settle after it is taken as the activation's, and the last-input
// tick may then lie in that window. Any hardware event in it is the person,
// and holds (outcome_unknown, since the focus moved). do reports whether it
// changed anything.
func (g *inputGuard) ownChange(do func() (bool, error)) error {
	if err := g.check(); err != nil {
		return err
	}
	start, err := g.clock.nowTick()
	if err != nil {
		g.held = true
		return userActive("the clock is unreadable (%v), so the rest of the input was not sent", err)
	}
	changed, doErr := do()
	if !changed {
		return doErr
	}
	g.changed = true
	g.clock.sleep(focusSettleMS)
	end, err := g.clock.nowTick()
	if err != nil {
		end = start + focusSettleMS
	}
	counts, running := g.detector.counts()
	if !running {
		g.held = true
		return userActive("the person's keyboard and pointer activity can no longer be observed, so the rest of the input was not sent")
	}
	if counts.hardware != g.seen.hardware {
		g.held = true
		return userActive("the person used the keyboard or pointer while Orcel moved the focus, so the rest of the input was not sent")
	}
	g.seen.foreign = counts.foreign
	g.ownWindow = true
	g.lastStart, g.lastEnd = start, end
	return doErr
}

// deliver runs one delivery call after the boundary check and records its
// window. send must make exactly one injection call, of events events; the
// hook must see all of them before the next boundary.
func (g *inputGuard) deliver(events int, send func() error) error {
	if err := g.check(); err != nil {
		return err
	}
	start, err := g.clock.nowTick()
	if err != nil {
		g.held = true
		return userActive("the clock is unreadable (%v), so the rest of the input was not sent", err)
	}
	sendErr := send()
	end, err := g.clock.nowTick()
	if err != nil {
		end = start + ownEventTrailMS
	}
	g.calls++
	g.ownSent += uint64(events)
	g.ownWindow = true
	g.lastStart, g.lastEnd = start, end
	return sendErr
}

// finish is the boundary after the last call: it settles, then reports
// whether the person stayed idle to the end, and the record the supervisor
// keeps for the next input. A person seen at the end leaves no record, so
// the next input is held from their tick.
func (g *inputGuard) finish(userTick uint32) *ownInputRecord {
	if g.calls == 0 || g.held {
		return nil
	}
	g.clock.sleep(ownEventTrailMS)
	if g.check() != nil {
		return nil
	}
	return &ownInputRecord{OwnTick: g.baseline, UserTick: userTick}
}

// formatOwnInput and parseOwnInput carry a record through ownInputEnv.
func formatOwnInput(record ownInputRecord) string {
	return strconv.FormatUint(uint64(record.OwnTick), 10) + ":" + strconv.FormatUint(uint64(record.UserTick), 10)
}

// parseOwnInput reads ownInputEnv. Anything malformed is no record, which
// only makes the hold longer (the live tick is then the person's).
func parseOwnInput(value string) *ownInputRecord {
	own, user, ok := strings.Cut(value, ":")
	if !ok {
		return nil
	}
	ownTick, err := strconv.ParseUint(own, 10, 32)
	if err != nil {
		return nil
	}
	userTick, err := strconv.ParseUint(user, 10, 32)
	if err != nil {
		return nil
	}
	return &ownInputRecord{OwnTick: uint32(ownTick), UserTick: uint32(userTick)}
}

// isRawInputOperation reports the operations that inject input.
func isRawInputOperation(op string) bool {
	switch op {
	case "input_move", "input_click", "input_drag", "input_scroll", "input_type_text", "input_key", "input_hotkey":
		return true
	default:
		return false
	}
}

// isHeldOperation reports the operations the three-second rule holds: raw
// input, and window actions, which move focus and windows under the person.
func isHeldOperation(op string) bool {
	return isRawInputOperation(op) || op == "window_action"
}
