// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// fakeWorld is one simulated timeline: the tick clock, the session's last
// input, the instants the person touches the machine, what the hook counted
// and what Orcel sent.
type fakeWorld struct {
	now         uint32
	last        uint32
	touches     []uint32
	hook        hookCounts
	hookDown    bool
	hookDeaf    bool
	hookRemoved bool
	oversleep   uint32
	unreadable  bool
	sleeps      []uint32
	sent        int
}

// advance moves the clock; every touch in the interval is a hardware event
// the hook counts and the last-input time shows.
func (w *fakeWorld) advance(ms uint32) {
	until := w.now + ms
	for _, touch := range w.touches {
		if touch > w.now && touch <= until {
			w.last = touch
			if !w.hookRemoved {
				w.hook.hardware++
			}
		}
	}
	w.now = until
}

func (w *fakeWorld) nowTick() (uint32, error) {
	if w.unreadable {
		return 0, errors.New("no clock in this test")
	}
	return w.now, nil
}

func (w *fakeWorld) lastInputTick() (uint32, error) {
	if w.unreadable {
		return 0, errors.New("no clock in this test")
	}
	return w.last, nil
}

// sleep records the request and advances the clock; with oversleep set,
// each sleep lasts that many times longer than asked, as SleepEx can.
func (w *fakeWorld) sleep(ms uint32) {
	w.sleeps = append(w.sleeps, ms)
	if w.oversleep > 1 {
		ms *= w.oversleep
	}
	w.advance(ms)
}

func (w *fakeWorld) counts() (hookCounts, bool) {
	return w.hook, !w.hookDown
}

// inject is one of Orcel's own SendInput calls of one event: 2 ms long, its
// event landing on the last-input clock in the middle, and seen by the hook
// as Orcel's own (unless the hook went deaf, as when Windows removes it).
func (w *fakeWorld) inject() error {
	w.advance(1)
	w.last = w.now
	if !w.hookDeaf && !w.hookRemoved {
		w.hook.own++
	}
	w.advance(1)
	w.sent++
	return nil
}

// guardFor starts a guard the way a worker does after the hold.
func guardFor(t *testing.T, w *fakeWorld, baseline uint32) *inputGuard {
	t.Helper()
	seen, _ := w.counts()
	guard, err := newInputGuard(w, w, baseline, seen)
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

func TestUserQuietPeriodIsTheBrowserTakeoverQuiet(t *testing.T) {
	// crates/orcel-browser-session/src/machine.rs is the single source of
	// truth for the quiet period; this host must use exactly its value.
	raw, err := os.ReadFile(filepath.Join("..", "..", "crates", "orcel-browser-session", "src", "machine.rs"))
	if err != nil {
		t.Fatalf("read the browser takeover machine: %v", err)
	}
	match := regexp.MustCompile(`(?m)^pub const QUIET_MS: u64 = ([0-9_]+);`).FindSubmatch(raw)
	if match == nil {
		t.Fatal("machine.rs no longer declares pub const QUIET_MS: u64")
	}
	value, err := strconv.ParseUint(strings.ReplaceAll(string(match[1]), "_", ""), 10, 32)
	if err != nil {
		t.Fatalf("QUIET_MS is not a number: %v", err)
	}
	if uint32(value) != userQuietMS || userQuietMS != 3000 {
		t.Fatalf("userQuietMS=%d, browser QUIET_MS=%d, founder rule 3000", userQuietMS, value)
	}
}

func TestQuietRemainingIsHeldAt2999AndReleasedAt3000(t *testing.T) {
	if got := quietRemainingMS(10_000+2_999, 10_000); got != 1 {
		t.Fatalf("2999 ms after the input: remaining=%d want 1", got)
	}
	if got := quietRemainingMS(10_000+3_000, 10_000); got != 0 {
		t.Fatalf("3000 ms after the input: remaining=%d want 0", got)
	}
	if got := quietRemainingMS(10_000, 10_000); got != userQuietMS {
		t.Fatalf("at the input: remaining=%d", got)
	}
	// The tick count wraps every 49.7 days; the idle time does not.
	if got := quietRemainingMS(100, ^uint32(0)-899); got != userQuietMS-1_000 {
		t.Fatalf("across the wrap: remaining=%d", got)
	}
	// A last input later than now cannot be measured: the whole period
	// (also just past the wrap: now 5, last input 14).
	if got := quietRemainingMS(10_000, 10_001); got != userQuietMS {
		t.Fatalf("a future tick: remaining=%d want %d", got, userQuietMS)
	}
	if got := quietRemainingMS(5, 14); got != userQuietMS {
		t.Fatalf("a future tick across the wrap: remaining=%d", got)
	}
	// Every new input restarts the period from itself.
	if got := quietRemainingMS(13_999, 12_000); got != 1_001 {
		t.Fatalf("after a newer input: remaining=%d", got)
	}
}

func TestHoldReleasesExactlyAt3000MsAfterThePersonsLastInput(t *testing.T) {
	for _, tc := range []struct {
		idle      uint32
		wantSleep []uint32
	}{
		{idle: 2_999, wantSleep: []uint32{1}},
		{idle: 3_000, wantSleep: nil},
		{idle: 100, wantSleep: []uint32{2_900}},
	} {
		world := &fakeWorld{now: 20_000, last: 20_000 - tc.idle}
		baseline, userLast, _, err := awaitUserQuiet(world, world, world.last, nil)
		if err != nil {
			t.Fatalf("idle %d: %v", tc.idle, err)
		}
		if baseline != 20_000-tc.idle || userLast != baseline {
			t.Fatalf("idle %d: baseline=%d userLast=%d", tc.idle, baseline, userLast)
		}
		if len(world.sleeps) != len(tc.wantSleep) || (len(tc.wantSleep) > 0 && world.sleeps[0] != tc.wantSleep[0]) {
			t.Fatalf("idle %d: sleeps=%v want %v", tc.idle, world.sleeps, tc.wantSleep)
		}
		if quietRemainingMS(world.now, userLast) != 0 {
			t.Fatalf("idle %d: released before 3000 ms (now %d, last %d)", tc.idle, world.now, userLast)
		}
	}
}

func TestAFutureTickHoldsAtOnceWithoutWaiting(t *testing.T) {
	world := &fakeWorld{now: 10_000, last: 10_500}
	if _, _, _, err := awaitUserQuiet(world, world, 10_500, nil); !isUserActive(err) {
		t.Fatalf("a future tick was not a hold: %v", err)
	}
	if len(world.sleeps) != 0 {
		t.Fatalf("a future tick waited %v instead of holding at once", world.sleeps)
	}
}

func TestNewPersonInputDuringTheHoldIsUserActiveAndResetsThePeriod(t *testing.T) {
	// The person last typed at 9_000; at 10_000 the hold waits 2_000 ms and
	// they type again at 10_500.
	world := &fakeWorld{now: 10_000, last: 9_000, touches: []uint32{10_500}}
	_, _, _, err := awaitUserQuiet(world, world, 9_000, nil)
	if !isUserActive(err) {
		t.Fatalf("input during the hold was not a hold: %v", err)
	}
	if world.sent != 0 {
		t.Fatal("something was sent")
	}
	// The next attempt is held 3000 ms from the new input, not the old one.
	world.now = 12_000
	_, _, _, err = awaitUserQuiet(world, world, world.last, nil)
	if err != nil {
		t.Fatalf("second attempt: %v", err)
	}
	if got := world.sleeps[len(world.sleeps)-1]; got != 1_500 {
		t.Fatalf("second hold slept %d ms, want 1500 (3000 after 10_500)", got)
	}
	// Only the hook sees it (the tick did not move): still a hold, for
	// hardware input and for input another program injects.
	for _, foreign := range []bool{false, true} {
		world = &fakeWorld{now: 10_000, last: 9_000}
		hookOnly := &hookOnlyTouch{world: world, at: 10_200, foreign: foreign}
		if _, _, _, err := awaitUserQuiet(world, hookOnly, 9_000, nil); !isUserActive(err) {
			t.Fatalf("a hook-only event (foreign %v) during the hold was not a hold: %v", foreign, err)
		}
	}
}

// hookOnlyTouch reports a person's event the tick does not show.
type hookOnlyTouch struct {
	world   *fakeWorld
	at      uint32
	foreign bool
}

func (h *hookOnlyTouch) counts() (hookCounts, bool) {
	if h.world.now < h.at {
		return hookCounts{}, true
	}
	if h.foreign {
		return hookCounts{foreign: 1}, true
	}
	return hookCounts{hardware: 1}, true
}

func TestInputAfterTheApprovalTickIsUserActiveNotAnError(t *testing.T) {
	world := &fakeWorld{now: 50_000, last: 49_000}
	_, _, _, err := awaitUserQuiet(world, world, 40_000, nil)
	if !isUserActive(err) {
		t.Fatalf("a moved tick was not a hold: %v", err)
	}
	if len(world.sleeps) != 0 {
		t.Fatalf("slept %v before refusing", world.sleeps)
	}
}

func TestOrcelsOwnInputDoesNotCountAsThePersons(t *testing.T) {
	// The person last touched the machine at 1_000. Orcel's previous input
	// left the tick at 9_800. At 10_000 the live tick is still exactly
	// Orcel's own: no hold.
	record := &ownInputRecord{OwnTick: 9_800, UserTick: 1_000}
	world := &fakeWorld{now: 10_000, last: 9_800}
	_, userLast, _, err := awaitUserQuiet(world, world, 9_800, record)
	if err != nil {
		t.Fatalf("own input was held: %v", err)
	}
	if userLast != 1_000 || len(world.sleeps) != 0 {
		t.Fatalf("userLast=%d sleeps=%v", userLast, world.sleeps)
	}
	// Any other tick is the person's: held from it.
	world = &fakeWorld{now: 10_000, last: 9_900}
	_, userLast, _, err = awaitUserQuiet(world, world, 9_900, record)
	if err != nil || userLast != 9_900 || len(world.sleeps) != 1 || world.sleeps[0] != 2_900 {
		t.Fatalf("person after Orcel: err=%v userLast=%d sleeps=%v", err, userLast, world.sleeps)
	}
	// Without a record the live tick is treated as the person's.
	world = &fakeWorld{now: 10_000, last: 9_800}
	_, _, _, err = awaitUserQuiet(world, world, 9_800, nil)
	if err != nil || len(world.sleeps) != 1 || world.sleeps[0] != 2_800 {
		t.Fatalf("no record: err=%v sleeps=%v", err, world.sleeps)
	}
	// The hook: only an injected event with Orcel's marker is Orcel's.
	const marker = uintptr(0x5eed)
	if !isOwnEvent(true, marker, marker) || isPersonEvent(true, marker, marker) {
		t.Fatal("Orcel's own marked event counted as the person's")
	}
	if !isPersonEvent(false, marker, marker) {
		t.Fatal("hardware input was not the person's")
	}
	if !isPersonEvent(true, 0, marker) || !isPersonEvent(true, 7, marker) {
		t.Fatal("another program's injected input was not treated as the person's")
	}
	if !isPersonEvent(true, 0, 0) {
		t.Fatal("without a marker, injected input must count as the person's")
	}
	// Only the low 32 bits travel with a pointer event: bits above them
	// do not change who sent it.
	high := uint64(0xABCD) << 32
	if isPersonEvent(true, uintptr(high|uint64(marker)), marker) {
		t.Fatal("Orcel's marker with other high bits counted as the person's")
	}
}

func TestUnknownActivityHoldsInsteadOfInjecting(t *testing.T) {
	world := &fakeWorld{now: 10_000, last: 1_000, unreadable: true}
	if _, _, _, err := awaitUserQuiet(world, world, 1_000, nil); !isUserActive(err) {
		t.Fatalf("unreadable tick: %v", err)
	}
	world = &fakeWorld{now: 10_000, last: 1_000, hookDown: true}
	if _, _, _, err := awaitUserQuiet(world, world, 1_000, nil); !isUserActive(err) {
		t.Fatalf("no hook: %v", err)
	}
	if _, err := newInputGuard(world, world, 1_000, hookCounts{}); !isUserActive(err) {
		t.Fatalf("guard without a hook: %v", err)
	}
}

func TestGuardLetsOrcelsOwnEventsThroughAndStopsAtThePerson(t *testing.T) {
	world := &fakeWorld{now: 10_000, last: 1_000}
	guard := guardFor(t, world, 1_000)
	for i := 0; i < 5; i++ {
		if err := guard.deliver(1, world.inject); err != nil {
			t.Fatalf("own call %d: %v", i, err)
		}
		world.advance(5)
	}
	if world.sent != 5 {
		t.Fatalf("sent=%d", world.sent)
	}
	record := guard.finish(1_000)
	if record == nil || record.UserTick != 1_000 || record.OwnTick != world.last {
		t.Fatalf("record=%+v last=%d", record, world.last)
	}

	// The person types between two of Orcel's calls: the next is not sent.
	world = &fakeWorld{now: 10_000, last: 1_000, touches: []uint32{10_006}}
	guard = guardFor(t, world, 1_000)
	if err := guard.deliver(1, world.inject); err != nil {
		t.Fatal(err)
	}
	world.advance(10)
	if err := guard.deliver(1, world.inject); !isUserActive(err) {
		t.Fatalf("second call after the person: %v", err)
	}
	if world.sent != 1 || guard.calls != 1 {
		t.Fatalf("sent=%d calls=%d", world.sent, guard.calls)
	}
	// And nothing after it, ever.
	world.touches = nil
	if err := guard.deliver(1, world.inject); !isUserActive(err) || world.sent != 1 {
		t.Fatalf("a held guard sent again: %v", err)
	}
	if guard.finish(1_000) != nil {
		t.Fatal("a held action left a record")
	}

	// Another program's injected event between Orcel's calls is the person.
	world = &fakeWorld{now: 10_000, last: 1_000}
	guard = guardFor(t, world, 1_000)
	if err := guard.deliver(1, world.inject); err != nil {
		t.Fatal(err)
	}
	world.hook.foreign++
	if err := guard.deliver(1, world.inject); !isUserActive(err) || world.sent != 1 {
		t.Fatalf("a foreign injected event was accepted: %v", err)
	}

	// A tick far from Orcel's own call stops it too.
	world = &fakeWorld{now: 10_000, last: 1_000}
	guard = guardFor(t, world, 1_000)
	if err := guard.deliver(1, world.inject); err != nil {
		t.Fatal(err)
	}
	world.advance(500)
	world.last = world.now - 10
	if err := guard.deliver(1, world.inject); !isUserActive(err) {
		t.Fatalf("a foreign tick was accepted: %v", err)
	}
}

// The hook is a liveness canary: once it stops seeing Orcel's own events
// (Windows removed it, say), nothing more is sent, even though the person
// may be typing inside the overlapping windows of continuous delivery that
// the tick check alone cannot tell apart.
func TestADeafHookHoldsWithinABoundedWait(t *testing.T) {
	world := &fakeWorld{now: 10_000, last: 1_000}
	guard := guardFor(t, world, 1_000)
	if err := guard.deliver(1, world.inject); err != nil {
		t.Fatal(err)
	}
	world.hookDeaf = true
	if err := guard.deliver(1, world.inject); err != nil {
		t.Fatalf("the call before the hook went deaf was held: %v", err)
	}
	before := world.now
	if err := guard.deliver(1, world.inject); !isUserActive(err) {
		t.Fatalf("a deaf hook was trusted: %v", err)
	}
	if world.sent != 2 {
		t.Fatalf("sent=%d after the hook went deaf", world.sent)
	}
	if waited := world.now - before; waited < hookLivenessWaitMS || waited > hookLivenessWaitMS+hookLivenessStepMS {
		t.Fatalf("waited %d ms for the canary, want about %d", waited, hookLivenessWaitMS)
	}
	// Sleeps that last three times longer than asked do not stretch the
	// wait: it is measured on the clock, not by counting sleeps.
	world = &fakeWorld{now: 10_000, last: 1_000, oversleep: 3}
	guard = guardFor(t, world, 1_000)
	if err := guard.deliver(1, world.inject); err != nil {
		t.Fatal(err)
	}
	world.hookDeaf = true
	if err := guard.deliver(1, world.inject); err != nil {
		t.Fatal(err)
	}
	before = world.now
	asked := len(world.sleeps)
	if err := guard.deliver(1, world.inject); !isUserActive(err) {
		t.Fatalf("a deaf hook was trusted: %v", err)
	}
	if waited := world.now - before; waited < hookLivenessWaitMS || waited > hookLivenessWaitMS+3*hookLivenessStepMS {
		t.Fatalf("with long sleeps the canary wait took %d ms, want at most %d", waited, hookLivenessWaitMS+3*hookLivenessStepMS)
	}
	if slept := len(world.sleeps) - asked; slept >= int(hookLivenessWaitMS/hookLivenessStepMS) {
		t.Fatalf("the canary wait counted %d sleeps instead of reading the clock", slept)
	}
	// A hook that reports late, within the wait, is fine.
	world = &fakeWorld{now: 10_000, last: 1_000}
	guard = guardFor(t, world, 1_000)
	world.hookDeaf = true
	if err := guard.deliver(2, world.inject); err != nil {
		t.Fatal(err)
	}
	late := &lateHook{world: world, at: world.now + 20, own: 2}
	guard.detector = late
	if err := guard.deliver(1, world.inject); err != nil {
		t.Fatalf("a hook reporting within the wait was not trusted: %v", err)
	}
}

// lateHook reports Orcel's own events only from a given instant on.
type lateHook struct {
	world *fakeWorld
	at    uint32
	own   uint64
}

func (h *lateHook) counts() (hookCounts, bool) {
	counts := h.world.hook
	if h.world.now >= h.at {
		counts.own = h.own
	}
	return counts, true
}

func TestMarkerNeverCarriesTheTouchAndPenSignature(t *testing.T) {
	for _, raw := range []uint64{0, 1, 0xFF515700, 0xFF5157FF, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0x80000000, 0x12345678FF515742} {
		marker := markerFromRandom(raw)
		if marker == 0 {
			t.Fatalf("raw %#x gave a zero marker", raw)
		}
		if uint64(marker) > 0x7FFFFFFF {
			t.Fatalf("raw %#x gave a marker %#x wider than 31 bits", raw, marker)
		}
		if uint32(marker)&touchPenSignatureMask == touchPenSignature {
			t.Fatalf("raw %#x gave the touch and pen signature %#x", raw, marker)
		}
	}
}

func TestStopAfterAFocusChangeIsNeverUserActive(t *testing.T) {
	world := &fakeWorld{now: 10_000, last: 1_000}
	guard := guardFor(t, world, 1_000)
	if guard.hasChanged() {
		t.Fatal("a fresh guard reports a change")
	}
	guard.changed = true
	if !guard.hasChanged() {
		t.Fatal("a focus change was not recorded")
	}
	world = &fakeWorld{now: 10_000, last: 1_000}
	guard = guardFor(t, world, 1_000)
	_ = guard.deliver(1, world.inject)
	if !guard.hasChanged() {
		t.Fatal("an injection was not a change")
	}
}

// Moving the focus injects nothing, so nothing during it is excused: any of
// the person's events the hook counts holds, and so does a last-input tick
// that moved, which also catches input made while the hook was silently
// removed. A hold after the focus moved is a change (outcome_unknown).
func TestAFocusChangeExcusesNothing(t *testing.T) {
	// Nobody touches anything: the send after the focus change goes.
	world := &fakeWorld{now: 10_000, last: 1_000}
	guard := guardFor(t, world, 1_000)
	if err := guard.ownChange(func() (bool, error) { world.advance(20); return true, nil }); err != nil {
		t.Fatalf("own focus change: %v", err)
	}
	if !guard.hasChanged() {
		t.Fatal("the focus change was not recorded")
	}
	if err := guard.deliver(1, world.inject); err != nil {
		t.Fatalf("the send after the focus change was held: %v", err)
	}

	// A hardware event while the focus moves holds the first send.
	world = &fakeWorld{now: 10_000, last: 1_000, touches: []uint32{10_010}}
	guard = guardFor(t, world, 1_000)
	if err := guard.ownChange(func() (bool, error) { world.advance(20); return true, nil }); err != nil {
		t.Fatal(err)
	}
	if err := guard.deliver(1, world.inject); !isUserActive(err) || world.sent != 0 {
		t.Fatalf("input was sent after the person typed while the focus moved: %v", err)
	}
	if !guard.hasChanged() {
		t.Fatal("a hold after the focus moved must not read as nothing changed")
	}

	// Another program's injected event while the focus moves holds too.
	world = &fakeWorld{now: 10_000, last: 1_000}
	guard = guardFor(t, world, 1_000)
	err := guard.ownChange(func() (bool, error) {
		world.advance(20)
		world.last = world.now
		world.hook.foreign++
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := guard.deliver(1, world.inject); !isUserActive(err) || world.sent != 0 {
		t.Fatalf("an injected event during the focus change was excused: %v", err)
	}

	// The hook was silently removed during the hold: it counts nothing, not
	// even hardware. The person types while the focus moves. The tick still
	// shows it, and nothing is sent.
	world = &fakeWorld{now: 10_000, last: 1_000, touches: []uint32{10_010}}
	guard = guardFor(t, world, 1_000)
	world.hookRemoved = true
	if err := guard.ownChange(func() (bool, error) { world.advance(200); return true, nil }); err != nil {
		t.Fatal(err)
	}
	if err := guard.deliver(1, world.inject); !isUserActive(err) || world.sent != 0 {
		t.Fatalf("input followed the person's typing past a removed hook: %v", err)
	}

	// A focus move closes the window of Orcel's earlier delivery call: a
	// tick inside that old window after the focus move holds.
	world = &fakeWorld{now: 10_000, last: 1_000}
	guard = guardFor(t, world, 1_000)
	if err := guard.deliver(1, world.inject); err != nil {
		t.Fatal(err)
	}
	if err := guard.ownChange(func() (bool, error) { world.advance(5); return true, nil }); err != nil {
		t.Fatal(err)
	}
	world.last = guard.lastEnd + 1
	if err := guard.check(); !isUserActive(err) {
		t.Fatalf("a tick inside the old delivery window was accepted after the focus move: %v", err)
	}

	// A focus that did not change records no change.
	world = &fakeWorld{now: 10_000, last: 1_000}
	guard = guardFor(t, world, 1_000)
	if err := guard.ownChange(func() (bool, error) { return false, nil }); err != nil {
		t.Fatal(err)
	}
	if guard.hasChanged() {
		t.Fatal("an unchanged focus was recorded as a change")
	}
	// The person before the focus change stops it before it happens.
	world = &fakeWorld{now: 10_000, last: 1_000, touches: []uint32{10_001}}
	guard = guardFor(t, world, 1_000)
	world.advance(5)
	ran := false
	if err := guard.ownChange(func() (bool, error) { ran = true; return true, nil }); !isUserActive(err) || ran {
		t.Fatalf("focus moved after the person acted: err=%v ran=%v", err, ran)
	}
}

func TestOwnInputRecordTravelsThroughTheWorkerEnvironment(t *testing.T) {
	record := ownInputRecord{OwnTick: 4_294_967_000, UserTick: 12}
	parsed := parseOwnInput(formatOwnInput(record))
	if parsed == nil || *parsed != record {
		t.Fatalf("round trip: %+v", parsed)
	}
	for _, bad := range []string{"", "1", "1:", ":1", "x:1", "1:-2", "4294967296:1", "1:2:3"} {
		if parseOwnInput(bad) != nil {
			t.Fatalf("malformed %q was accepted", bad)
		}
	}
}

func TestSupervisorKeepsOwnInputAndNeverForwardsIt(t *testing.T) {
	s := newSupervisor()
	var seen []*ownInputRecord
	native := func(answer hostResponse) func(hostRequest) hostResponse {
		return func(req hostRequest) hostResponse {
			seen = append(seen, req.ownInput)
			answer.ID = req.ID
			return answer
		}
	}
	click := hostRequest{ID: 1, Op: "input_click"}
	done := success(1)
	done.OwnInput = &ownInputRecord{OwnTick: 500, UserTick: 100}
	resp := s.dispatch(click, native(done))
	if resp.OwnInput != nil {
		t.Fatal("the record was forwarded to orceld")
	}
	if seen[0] != nil {
		t.Fatal("the first input had a record")
	}
	// The next held operation gets it; a hold before injecting keeps it.
	s.dispatch(hostRequest{ID: 2, Op: "window_action"}, native(failure(2, userActiveCode, "held")))
	if seen[1] == nil || *seen[1] != (ownInputRecord{OwnTick: 500, UserTick: 100}) {
		t.Fatalf("window action got %+v", seen[1])
	}
	s.dispatch(hostRequest{ID: 3, Op: "input_key"}, native(failure(3, userActiveCode, "held")))
	if s.ownInput == nil {
		t.Fatal("a hold before injecting dropped the record")
	}
	// A non-held operation never gets it.
	s.dispatch(hostRequest{ID: 4, Op: "list_windows"}, native(success(4)))
	if seen[3] != nil {
		t.Fatal("an observation got the record")
	}
	// An input that may have injected without a record clears it.
	s.dispatch(hostRequest{ID: 5, Op: "input_click"}, native(failure(5, "outcome_unknown", "part done")))
	if s.ownInput != nil {
		t.Fatal("an outcome_unknown input kept the record")
	}
}
