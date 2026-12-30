//! Drag files out of the window: the source side of the X11 XDND protocol.
//!
//! winit has no API for this. While the mouse button is down, X11 keeps sending pointer events
//! to our own window, so a second connection only has to follow the pointer, talk to the
//! window below it, and serve the file list. The files are unpacked after the user lets go.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::*;
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;
use x11rb::{COPY_DEPTH_FROM_PARENT, NONE};

x11rb::atom_manager! {
    Atoms: AtomsCookie {
        XdndAware, XdndProxy, XdndEnter, XdndPosition, XdndStatus, XdndLeave, XdndDrop,
        XdndFinished, XdndSelection, XdndActionCopy, TARGETS, RUSTYRAR_TIME,
        URI_LIST: b"text/uri-list",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    /// The button is down. `true` when the window below the pointer takes the files.
    Dragging(bool),
    /// Dropped on a window that takes files. The app must unpack them now.
    NeedFiles,
    /// Set by the app: the files are on disk.
    FilesReady,
    /// Set by the app: unpacking failed or was cancelled.
    FilesFailed,
    /// The drag is over. `true` when the target took the files.
    Finished(bool),
}

pub type SharedPhase = Arc<Mutex<Phase>>;

/// Starts to follow a drag from `own_window`. `uris` may point to files that do not exist yet.
pub fn start(own_window: u32, uris: Vec<String>, wake: impl Fn() + Send + 'static) -> SharedPhase {
    let phase: SharedPhase = Arc::new(Mutex::new(Phase::Dragging(false)));
    let shared = phase.clone();
    std::thread::spawn(move || {
        let data = uris.iter().map(|u| format!("{u}\r\n")).collect::<String>();
        let taken = Drag::new(own_window, data.into_bytes(), shared.clone())
            .and_then(|mut d| d.run(&wake))
            .unwrap_or(false);
        *shared.lock().unwrap() = Phase::Finished(taken);
        wake();
    });
    phase
}

type Res<T> = Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Target {
    window: Window,
    /// Where messages go. Differs from `window` only when the window names a proxy.
    dest: Window,
    version: u32,
}

struct Drag {
    conn: RustConnection,
    root: Window,
    source: Window,
    own_window: Window,
    atoms: Atoms,
    data: Vec<u8>,
    phase: SharedPhase,
    time: u32,
    target: Option<Target>,
    accepted: bool,
    waiting_status: Option<Instant>,
    finished: Option<bool>,
}

impl Drag {
    fn new(own_window: Window, data: Vec<u8>, phase: SharedPhase) -> Res<Self> {
        let (conn, screen) = x11rb::connect(None)?;
        let atoms = Atoms::new(&conn)?.reply()?;
        let root = conn.setup().roots[screen].root;
        let source = conn.generate_id()?;
        conn.create_window(
            COPY_DEPTH_FROM_PARENT,
            source,
            root,
            -10,
            -10,
            1,
            1,
            0,
            WindowClass::INPUT_OUTPUT,
            0,
            &CreateWindowAux::new()
                .override_redirect(1)
                .event_mask(EventMask::PROPERTY_CHANGE),
        )?;
        // ICCCM wants a real server time, which a property change on our window reports.
        conn.change_property8(
            PropMode::REPLACE,
            source,
            atoms.RUSTYRAR_TIME,
            AtomEnum::STRING,
            b"",
        )?;
        conn.flush()?;
        let time = loop {
            if let Event::PropertyNotify(e) = conn.wait_for_event()? {
                break e.time;
            }
        };
        conn.set_selection_owner(source, atoms.XdndSelection, time)?;
        conn.flush()?;
        Ok(Self {
            conn,
            root,
            source,
            own_window,
            atoms,
            data,
            phase,
            time,
            target: None,
            accepted: false,
            waiting_status: None,
            finished: None,
        })
    }

    fn set_phase(&self, new: Phase, wake: &impl Fn()) {
        let mut phase = self.phase.lock().unwrap();
        if *phase != new {
            *phase = new;
            wake();
        }
    }

    fn run(&mut self, wake: &impl Fn()) -> Res<bool> {
        let tick = Duration::from_millis(12);
        let mut last_pos = None;
        loop {
            self.pump()?;
            let ptr = self.conn.query_pointer(self.root)?.reply()?;
            if self.escape_pressed()? {
                self.leave()?;
                return Ok(false);
            }
            let pos = (ptr.root_x, ptr.root_y);
            if !ptr.mask.contains(KeyButMask::BUTTON1) {
                break;
            }
            let under = self.target_below(ptr.child)?;
            if under != self.target {
                self.leave()?;
                self.target = under;
                last_pos = None;
                if let Some(t) = under {
                    let head = t.version << 24;
                    self.send(t, self.atoms.XdndEnter, [head, self.atoms.URI_LIST, 0, 0])?;
                }
            }
            // One position message at a time, as the protocol asks. Do not wait for ever.
            let free = self
                .waiting_status
                .is_none_or(|t| t.elapsed() > Duration::from_secs(1));
            if let Some(t) = self.target.filter(|_| free && last_pos != Some(pos)) {
                self.send_position(t, pos)?;
                last_pos = Some(pos);
            }
            self.set_phase(Phase::Dragging(self.accepted), wake);
            std::thread::sleep(tick);
        }

        // Released. Let the answer to the last position arrive first.
        let released = Instant::now();
        while self.waiting_status.is_some() && released.elapsed() < Duration::from_millis(1500) {
            self.pump()?;
            std::thread::sleep(tick);
        }
        let Some(target) = self.target.filter(|_| self.accepted) else {
            self.leave()?;
            return Ok(false);
        };

        self.set_phase(Phase::NeedFiles, wake);
        loop {
            // The target may already ask for the list, so keep answering while files unpack.
            self.pump()?;
            let phase = *self.phase.lock().unwrap();
            match phase {
                Phase::FilesReady => break,
                Phase::FilesFailed => {
                    self.leave()?;
                    return Ok(false);
                }
                _ => {}
            }
            std::thread::sleep(tick);
        }
        self.send(target, self.atoms.XdndDrop, [0, self.time, 0, 0])?;
        let dropped = Instant::now();
        while self.finished.is_none() && dropped.elapsed() < Duration::from_secs(60) {
            self.pump()?;
            std::thread::sleep(tick);
        }
        Ok(self.finished.unwrap_or(false))
    }

    /// Keycode 9 is Escape on every evdev keyboard, whatever the layout.
    fn escape_pressed(&self) -> Res<bool> {
        Ok(self.conn.query_keymap()?.reply()?.keys[1] & 0b10 != 0)
    }

    fn property32(&self, window: Window, name: Atom) -> Option<u32> {
        let reply = self
            .conn
            .get_property(false, window, name, AtomEnum::ANY, 0, 1)
            .ok()?
            .reply()
            .ok()?;
        reply.value32()?.next()
    }

    /// Walks down from a child of the root to the first window that speaks XDND.
    fn target_below(&self, child: Window) -> Res<Option<Target>> {
        let mut window = child;
        while window != NONE {
            if window == self.own_window {
                return Ok(None);
            }
            let dest = self
                .property32(window, self.atoms.XdndProxy)
                .filter(|p| self.property32(*p, self.atoms.XdndProxy) == Some(*p))
                .unwrap_or(window);
            if let Some(version) = self.property32(dest, self.atoms.XdndAware) {
                return Ok((version >= 3).then_some(Target {
                    window,
                    dest,
                    version: version.min(5),
                }));
            }
            // The window can close at any moment; then there is simply no target.
            window = match self.conn.query_pointer(window)?.reply() {
                Ok(r) => r.child,
                Err(_) => NONE,
            };
        }
        Ok(None)
    }

    fn send(&self, to: Target, kind: Atom, rest: [u32; 4]) -> Res<()> {
        let data = [self.source, rest[0], rest[1], rest[2], rest[3]];
        let event = ClientMessageEvent::new(32, to.window, kind, data);
        self.conn
            .send_event(false, to.dest, EventMask::NO_EVENT, event)?;
        self.conn.flush()?;
        Ok(())
    }

    fn send_position(&mut self, t: Target, (x, y): (i16, i16)) -> Res<()> {
        let xy = (u32::from(x as u16) << 16) | u32::from(y as u16);
        let msg = [0, xy, self.time, self.atoms.XdndActionCopy];
        self.send(t, self.atoms.XdndPosition, msg)?;
        self.waiting_status = Some(Instant::now());
        Ok(())
    }

    fn leave(&mut self) -> Res<()> {
        if let Some(t) = self.target.take() {
            self.send(t, self.atoms.XdndLeave, [0; 4])?;
        }
        self.accepted = false;
        self.waiting_status = None;
        Ok(())
    }

    fn pump(&mut self) -> Res<()> {
        while let Some(event) = self.conn.poll_for_event()? {
            match event {
                Event::ClientMessage(e) if e.format == 32 => {
                    let d = e.data.as_data32();
                    let ours = self.target.is_some_and(|t| t.window == d[0]);
                    if e.type_ == self.atoms.XdndStatus && ours {
                        self.accepted = d[1] & 1 != 0;
                        self.waiting_status = None;
                    } else if e.type_ == self.atoms.XdndFinished && ours {
                        let version = self.target.map_or(0, |t| t.version);
                        self.finished = Some(version < 5 || d[1] & 1 != 0);
                    }
                }
                Event::SelectionRequest(e) => self.serve(&e)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn serve(&self, e: &SelectionRequestEvent) -> Res<()> {
        let mut property = if e.property == NONE { e.target } else { e.property };
        if e.target == self.atoms.TARGETS {
            let list = [self.atoms.TARGETS, self.atoms.URI_LIST];
            self.conn
                .change_property32(PropMode::REPLACE, e.requestor, property, AtomEnum::ATOM, &list)?;
        } else if e.target == self.atoms.URI_LIST {
            self.conn
                .change_property8(PropMode::REPLACE, e.requestor, property, e.target, &self.data)?;
        } else {
            property = NONE;
        }
        let answer = SelectionNotifyEvent {
            response_type: SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: e.time,
            requestor: e.requestor,
            selection: e.selection,
            target: e.target,
            property,
        };
        self.conn
            .send_event(false, e.requestor, EventMask::NO_EVENT, answer)?;
        self.conn.flush()?;
        Ok(())
    }
}
