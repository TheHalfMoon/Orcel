// Copyright 2026 TheHalfMoon contributors
// SPDX-License-Identifier: Apache-2.0
//! SG-000036 end to end on Windows: the bounded click (`uia.input/execute`)
//! through the kernel registry, `ComputerHostAdapter` and the real
//! `orcel-computer-host`, which ORCEL_COMPUTER_HOST_BIN names, against a
//! disposable Windows Forms window this test starts.
//!
//! Runs only with `ORCEL_UIA_EXECUTE_LIVE=1`, and then fails rather than
//! skips. CI sets it on the Windows runner (a disposable machine); it calls
//! UIA patterns on the test's own window and nothing else. It drives the
//! registry and adapter directly, as the service route does after its gate;
//! orceld's deprecated route (no service) actuates nothing.
//!
//! Points are measured on the captured frame: the window reports its
//! controls in screen coordinates together with both capture origins it
//! has (the DWM extended frame bounds a Windows Graphics Capture frame
//! covers, and the window rectangle a PrintWindow frame covers), and the
//! test converts with the origin whose size equals the frame the registry
//! captured.
//!
//! What it shows, each step printing one `SG36-LIVE` evidence line:
//! - a click on a text field is refused at resolution, before any approval
//!   would be asked (the element has only ValuePattern; no coordinate
//!   click, no typing);
//! - a click on a button resolves to that button and InvokePattern, and
//!   executing it changes what the window shows (`clicks=1`);
//! - the text field's value is set through the element value action;
//! - a click whose element is replaced at the same point after resolution
//!   (a new button with the same name, control type and automation id; the
//!   approved one still exists, moved elsewhere) is refused as stale by the
//!   host's point check and the window does not change;
//! - a fresh lease on the replacement button executes (`clicks=2`).

#![cfg(windows)]

use orcel_contracts::FailureCode;
use orcel_provider_uia::{
    ActivationPattern, ComputerHostAdapter, ExecuteBinding, NativeElement, UiaAdapter, UiaRegistry,
    VisualRegion, CAPTURE_SCOPE_TARGET_WINDOW,
};
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WORKSPACE: &str = "sg36-live-workspace";
const POLICY: &str = "sg-000036-live";

const HELPER: &str = r#"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SG36Geometry {
  [StructLayout(LayoutKind.Sequential)]
  public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
  [DllImport("dwmapi.dll")]
  public static extern int DwmGetWindowAttribute(IntPtr hwnd, int attribute, out RECT rect, int size);
  [DllImport("user32.dll")]
  public static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
}
'@
$global:clicks = 0
$global:form = New-Object System.Windows.Forms.Form
$global:form.Text = '__TITLE__'
$global:form.StartPosition = 'Manual'
$global:form.Location = New-Object System.Drawing.Point(80, 80)
$global:form.Size = New-Object System.Drawing.Size(560, 380)
$global:label = New-Object System.Windows.Forms.Label
$global:label.Name = 'SG36Clicks'
$global:label.Text = 'clicks=0'
$global:label.Location = New-Object System.Drawing.Point(20, 260)
$global:label.Size = New-Object System.Drawing.Size(300, 30)
function New-SG36Target {
  $button = New-Object System.Windows.Forms.Button
  $button.Name = 'SG36Target'
  $button.Text = 'SG36 Target'
  $button.Location = New-Object System.Drawing.Point(20, 20)
  $button.Size = New-Object System.Drawing.Size(300, 80)
  $button.Add_Click({
    $global:clicks = $global:clicks + 1
    $global:label.Text = ('clicks={0}' -f $global:clicks)
  })
  return $button
}
$global:target = New-SG36Target
$global:replace = New-Object System.Windows.Forms.Button
$global:replace.Name = 'SG36Replace'
$global:replace.Text = 'SG36 Replace'
$global:replace.Location = New-Object System.Drawing.Point(360, 20)
$global:replace.Size = New-Object System.Drawing.Size(160, 40)
$global:replace.Add_Click({
  $old = $global:target
  $old.Text = 'SG36 Moved'
  $old.Name = 'SG36Moved'
  $old.Location = New-Object System.Drawing.Point(340, 140)
  $old.Size = New-Object System.Drawing.Size(160, 40)
  $global:target = New-SG36Target
  $global:form.Controls.Add($global:target)
  $global:target.BringToFront()
})
$global:text = New-Object System.Windows.Forms.TextBox
$global:text.Name = 'SG36Value'
$global:text.Text = 'before'
$global:text.Location = New-Object System.Drawing.Point(20, 140)
$global:text.Size = New-Object System.Drawing.Size(300, 30)
$global:form.Controls.Add($global:target)
$global:form.Controls.Add($global:replace)
$global:form.Controls.Add($global:text)
$global:form.Controls.Add($global:label)
$global:form.Add_Shown({
  $handle = $global:form.Handle
  $w = New-Object SG36Geometry+RECT
  [void][SG36Geometry]::GetWindowRect($handle, [ref]$w)
  $d = New-Object SG36Geometry+RECT
  [void][SG36Geometry]::DwmGetWindowAttribute($handle, 9, [ref]$d, 16)
  $t = $global:target.PointToScreen((New-Object System.Drawing.Point(150, 40)))
  $e = $global:text.PointToScreen((New-Object System.Drawing.Point(150, 8)))
  $fields = @($handle.ToInt64(), $t.X, $t.Y, $e.X, $e.Y, $w.Left, $w.Top, $w.Right, $w.Bottom, $d.Left, $d.Top, $d.Right, $d.Bottom)
  [Console]::Out.WriteLine('READY:' + ($fields -join ':'))
  [Console]::Out.Flush()
})
[System.Windows.Forms.Application]::Run($global:form)
"#;

/// A screen rectangle: left, top, right, bottom.
type ScreenRect = [i64; 4];

/// The disposable window: its handle, the screen positions of the target
/// button's centre and of a point inside the text field, and the two capture
/// origins it has, all as the window itself measured them.
struct Helper {
    child: Child,
    title: String,
    hwnd: u64,
    target: (i64, i64),
    text: (i64, i64),
    window_rect: ScreenRect,
    dwm_bounds: ScreenRect,
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Helper {
    /// Converts a screen point into the coordinates of a captured frame of
    /// this window: the frame's origin is the capture origin whose size is
    /// the frame's size (WGC: the DWM bounds; PrintWindow: the window
    /// rectangle). Also names which one it was.
    fn on_frame(&self, screen: (i64, i64), width: u64, height: u64) -> ((u64, u64), &'static str) {
        let size = |rect: &ScreenRect| (rect[2] - rect[0], rect[3] - rect[1]);
        let frame = (width as i64, height as i64);
        let (origin, kind) = if size(&self.dwm_bounds) == frame {
            (&self.dwm_bounds, "dwm-frame-bounds")
        } else if size(&self.window_rect) == frame {
            (&self.window_rect, "window-rect")
        } else {
            panic!(
                "frame {width}x{height} matches neither the DWM bounds {:?} nor the window rectangle {:?}",
                self.dwm_bounds, self.window_rect
            );
        };
        let x = screen.0 - origin[0];
        let y = screen.1 - origin[1];
        assert!(
            x >= 4 && y >= 4 && (x as u64) + 4 < width && (y as u64) + 4 < height,
            "the point {screen:?} is not inside the {kind} frame"
        );
        ((x as u64, y as u64), kind)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn launch_helper() -> Helper {
    let title = format!("SG36 Bounded Click {}-{}", std::process::id(), now_ms());
    let script = HELPER.replace("__TITLE__", &title);
    let mut child = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-STA",
            "-Command",
            &script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the helper window starts");
    let stdout = child.stdout.take().expect("helper stdout");
    let (send, receive) = channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = send.send(line);
    });
    // Windows Forms first-load compilation on a shared runner can be slow;
    // only a real READY line passes.
    let line = receive
        .recv_timeout(Duration::from_secs(60))
        .expect("the helper window reported READY within 60 s");
    let fields: Vec<i64> = line
        .trim()
        .strip_prefix("READY:")
        .unwrap_or_else(|| panic!("unexpected helper line {line:?}"))
        .split(':')
        .map(|field| field.parse().expect("a numeric READY field"))
        .collect();
    assert_eq!(fields.len(), 13, "READY fields: {line:?}");
    Helper {
        child,
        title,
        hwnd: u64::try_from(fields[0]).expect("a window handle"),
        target: (fields[1], fields[2]),
        text: (fields[3], fields[4]),
        window_rect: [fields[5], fields[6], fields[7], fields[8]],
        dwm_bounds: [fields[9], fields[10], fields[11], fields[12]],
    }
}

fn find_window(registry: &mut UiaRegistry, adapter: &ComputerHostAdapter, title: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let listing = registry
            .list_windows(adapter, WORKSPACE, POLICY)
            .expect("window list");
        if let Some(entry) = listing["windows"]
            .as_array()
            .and_then(|windows| windows.iter().find(|window| window["title"] == title))
        {
            return entry.clone();
        }
        assert!(Instant::now() < deadline, "helper never listed: {listing}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// The SG-000036 chain for one screen point: capture the window, convert
/// the point onto the captured frame, propose an 8x8 region centred on it,
/// derive its centre, grant the lease. Returns the lease and the capture
/// origin the frame matched.
fn lease_at(
    registry: &mut UiaRegistry,
    adapter: &ComputerHostAdapter,
    window: &Value,
    helper: &Helper,
    screen: (i64, i64),
) -> (ExecuteBinding, &'static str) {
    let window_id = window["window_id"].as_str().expect("window id");
    let generation = window["window_generation"].as_u64().expect("generation");
    let frame = registry
        .capture_window(
            adapter,
            window_id,
            generation,
            CAPTURE_SCOPE_TARGET_WINDOW,
            WORKSPACE,
            POLICY,
        )
        .expect("window capture");
    let frame_id = frame["frame_id"].as_str().expect("frame id");
    let capture_generation = frame["capture_generation"]
        .as_u64()
        .expect("capture generation");
    let (point, origin) = helper.on_frame(
        screen,
        frame["width"].as_u64().expect("frame width"),
        frame["height"].as_u64().expect("frame height"),
    );
    let proposal = registry
        .propose_visual_target(
            frame_id,
            capture_generation,
            VisualRegion {
                x: point.0 - 4,
                y: point.1 - 4,
                width: 8,
                height: 8,
            },
            WORKSPACE,
            POLICY,
        )
        .expect("visual proposal");
    let derived = registry
        .derive_coordinates(
            proposal["proposal_id"].as_str().expect("proposal id"),
            proposal["proposal_generation"]
                .as_u64()
                .expect("proposal generation"),
            WORKSPACE,
            POLICY,
        )
        .expect("coordinate derivation");
    let binding = registry
        .grant_input_lease(
            derived["coord_id"].as_str().expect("coord id"),
            derived["derivation_generation"]
                .as_u64()
                .expect("derivation generation"),
            "click",
            WORKSPACE,
            POLICY,
            now_ms(),
        )
        .expect("input lease");
    assert_eq!((binding.x, binding.y), point, "the lease names the point");
    (binding, origin)
}

fn find_named<'a>(elements: &'a [NativeElement], name: &str) -> Option<&'a NativeElement> {
    for element in elements {
        if element.name == name {
            return Some(element);
        }
        if let Some(found) = find_named(&element.children, name) {
            return Some(found);
        }
    }
    None
}

fn find_control<'a>(
    elements: &'a [NativeElement],
    control_type: &str,
) -> Option<&'a NativeElement> {
    for element in elements {
        if element.control_type == control_type {
            return Some(element);
        }
        if let Some(found) = find_control(&element.children, control_type) {
            return Some(found);
        }
    }
    None
}

/// Polls the live tree until `check` holds (Windows Forms runs a click
/// handler after Invoke returns).
fn wait_for(
    adapter: &ComputerHostAdapter,
    hwnd: u64,
    what: &str,
    check: impl Fn(&[NativeElement]) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let tree = adapter.read_tree(hwnd).expect("tree read");
        if check(&tree) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn sg000036_bounded_click_is_a_uia_pattern_on_the_approved_element() {
    if std::env::var("ORCEL_UIA_EXECUTE_LIVE").as_deref() != Ok("1") {
        eprintln!("SG-000036 live bounded click not run: ORCEL_UIA_EXECUTE_LIVE is not 1");
        return;
    }
    let host = std::env::var_os("ORCEL_COMPUTER_HOST_BIN")
        .expect("ORCEL_COMPUTER_HOST_BIN names orcel-computer-host");
    let helper = launch_helper();
    let adapter = ComputerHostAdapter::from_path(host).expect("orcel-computer-host negotiated");
    let mut registry = UiaRegistry::new();
    let window = find_window(&mut registry, &adapter, &helper.title);
    let hwnd = helper.hwnd;

    // 1. A click on the text field: refused at resolution, before approval.
    let (lease, origin) = lease_at(&mut registry, &adapter, &window, &helper, helper.text);
    println!("SG36-LIVE frame-origin={origin}");
    let refused = registry
        .resolve_input_target(&adapter, &lease.lease_id, WORKSPACE, POLICY, now_ms())
        .expect_err("a click on a text field is refused");
    assert_eq!(refused.code, FailureCode::CapabilityDenied, "{refused:?}");
    assert!(
        refused.message.contains("text field"),
        "refused at resolution as a text field: {refused:?}"
    );
    let error = registry
        .execute_input(&adapter, &lease.lease_id, WORKSPACE, POLICY, now_ms())
        .expect_err("an unresolved lease never executes");
    assert_eq!(error.code, FailureCode::CapabilityDenied, "{error:?}");
    println!(
        "SG36-LIVE text-field-click refused CapabilityDenied at resolution: {}",
        refused.message
    );

    // 2. A click on the button: resolved to the button and Invoke; the
    // window shows the click.
    let (lease, _) = lease_at(&mut registry, &adapter, &window, &helper, helper.target);
    let target = registry
        .resolve_input_target(&adapter, &lease.lease_id, WORKSPACE, POLICY, now_ms())
        .expect("the button resolves");
    assert_eq!(target.pattern, ActivationPattern::Invoke);
    assert_eq!(target.control_type, "Button");
    assert_eq!(target.name, "SG36 Target");
    let evidence = registry
        .execute_input(&adapter, &lease.lease_id, WORKSPACE, POLICY, now_ms())
        .expect("the bounded click executes");
    assert_eq!(evidence["pattern"], "Invoke");
    assert_eq!(evidence["element_control_type"], "Button");
    assert_eq!(registry.lease_consumed(&lease.lease_id), Some(true));
    wait_for(&adapter, hwnd, "clicks=1", |tree| {
        find_named(tree, "clicks=1").is_some()
    });
    println!("SG36-LIVE invoke-changed-state clicks=1 pattern=Invoke");

    // 3. The text field's value, through the element value action.
    let window_id = window["window_id"].as_str().expect("window id");
    let generation = window["window_generation"].as_u64().expect("generation");
    let observed = registry
        .observe_tree(
            &adapter, window_id, generation, None, None, WORKSPACE, POLICY,
        )
        .expect("tree observation");
    let tree_generation = observed["tree_generation"]
        .as_u64()
        .expect("tree generation");
    let edit = observed["nodes"]
        .as_array()
        .and_then(|nodes| nodes.iter().find(|node| node["control_type"] == "Edit"))
        .expect("the text field is observed")
        .clone();
    registry
        .set_value_element(
            &adapter,
            edit["element_id"].as_str().expect("element id"),
            tree_generation,
            "Edit",
            "after sg36",
            WORKSPACE,
            POLICY,
        )
        .expect("the value is set");
    wait_for(&adapter, hwnd, "the new value", |tree| {
        find_control(tree, "Edit").and_then(|edit| edit.value.as_deref()) == Some("after sg36")
    });
    println!("SG36-LIVE value-set Edit=after sg36");

    // 4. The element at the point is replaced after resolution: a new button
    // with the same name, control type and automation id takes the point,
    // and the approved one (still alive) moves away. The host finds the
    // approved element by its runtime id but refuses at the point check;
    // the window does not change.
    let (lease, _) = lease_at(&mut registry, &adapter, &window, &helper, helper.target);
    let resolved = registry
        .resolve_input_target(&adapter, &lease.lease_id, WORKSPACE, POLICY, now_ms())
        .expect("the button resolves");
    let tree = adapter.read_tree(hwnd).expect("tree read");
    let replace = find_named(&tree, "SG36 Replace")
        .expect("the replace button")
        .runtime_id
        .clone();
    adapter
        .invoke_element(hwnd, &replace)
        .expect("the test replaces its own button");
    wait_for(&adapter, hwnd, "the replaced button", |tree| {
        find_named(tree, "SG36 Target")
            .is_some_and(|button| button.runtime_id != resolved.runtime_id)
            && find_named(tree, "SG36 Moved")
                .is_some_and(|button| button.runtime_id == resolved.runtime_id)
    });
    let error = registry
        .execute_input(&adapter, &lease.lease_id, WORKSPACE, POLICY, now_ms())
        .expect_err("a replaced element is refused");
    assert_eq!(error.code, FailureCode::TargetStale, "{error:?}");
    assert!(
        error.message.contains("approved point"),
        "refused by the point check: {error:?}"
    );
    assert_eq!(registry.lease_consumed(&lease.lease_id), Some(false));
    std::thread::sleep(Duration::from_millis(500));
    let tree = adapter.read_tree(hwnd).expect("tree read");
    assert!(
        find_named(&tree, "clicks=1").is_some(),
        "the stale click changed the window"
    );
    println!(
        "SG36-LIVE stale-target refused TargetStale: {}",
        error.message
    );

    // 5. A fresh lease names the replacement and executes.
    let (lease, _) = lease_at(&mut registry, &adapter, &window, &helper, helper.target);
    let fresh = registry
        .resolve_input_target(&adapter, &lease.lease_id, WORKSPACE, POLICY, now_ms())
        .expect("the replacement resolves");
    assert_ne!(fresh.runtime_id, resolved.runtime_id);
    registry
        .execute_input(&adapter, &lease.lease_id, WORKSPACE, POLICY, now_ms())
        .expect("the fresh bounded click executes");
    wait_for(&adapter, hwnd, "clicks=2", |tree| {
        find_named(tree, "clicks=2").is_some()
    });
    println!("SG36-LIVE replaced-target fresh-lease clicks=2");
}
