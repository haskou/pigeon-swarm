// SPDX-License-Identifier: AGPL-3.0-only
//! Two windows of the app on one thread, without a webview: each is the page
//! that the app opens its window over, on the real backends. A test presses a
//! button by its words, and reads what the page draws.

use std::path::Path;
use std::pin::Pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use dioxus::prelude::VirtualDom;
use pigeon_client::backend;
use pigeon_client::screens::removed::deletion::ProfileFolder;
use pigeon_client::start_folder::{self, StartFolder};
use pigeon_client::text::Language;
use tokio::time::Instant;

use crate::drawn::{Drawn, Named};
use crate::events::{Elements, form_data, hand};
use crate::support;

/// How long a window may take to draw what a step waits for.
const STEP_WAIT: Duration = Duration::from_secs(45);

/// How often a wait for something outside the windows looks at it.
const LOOK: Duration = Duration::from_millis(100);

/// Whose window it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Person {
    Ada,
    Bruno,
}

impl Person {
    pub const BOTH: [Self; 2] = [Self::Ada, Self::Bruno];
}

/// One window. The page is the first field, so the backends in it end before
/// the lock of the folder is free.
struct Window {
    page: VirtualDom,
    elements: Elements,
    html: String,
    _folder: StartFolder,
}

impl Window {
    /// Opens the page on the profile folder `dir`, as a start of the app does,
    /// with the key store of the tests on this system.
    fn open(dir: &Path) -> Self {
        let folder = match start_folder::open(dir) {
            Ok(folder) => folder,
            Err(refusal) => panic!("the start was refused: {refusal:?}"),
        };
        let backends = match backend::start_with_environment(&folder, support::environment) {
            Ok(backends) => backends,
            Err(error) => panic!("the backends do not start: {error}"),
        };
        let catalogue = match pigeon_client::text::load() {
            Ok(catalogue) => Rc::new(catalogue),
            Err(error) => panic!("no words: {error}"),
        };
        let folder_words = ProfileFolder(None);
        let mut window = Self {
            page: pigeon_client::app::page(backends, catalogue, Language::ENGLISH, folder_words),
            elements: Elements::default(),
            html: String::new(),
            _folder: folder,
        };
        let edits = window.page.rebuild_to_vec().edits;
        window.elements.remember(&edits);
        window.draw();
        window
    }

    /// Runs what is ready and draws. No line of the app says that a message was
    /// delivered.
    fn draw(&mut self) {
        let edits = self.page.render_immediate_to_vec().edits;
        self.elements.remember(&edits);
        self.html = dioxus_ssr::render(&self.page);
        let delivered = self.html.to_lowercase().contains("delivered");
        assert!(!delivered, "a line says delivered: {}", self.shown());
    }

    /// What the page shows, for a message of a failed test: never the seed.
    fn shown(&self) -> String {
        if self.html.contains("seed-grid") {
            return "the screen of the seed".to_owned();
        }
        Drawn::of(&self.html).all_words()
    }
}

/// The windows of both people.
pub struct Windows(Vec<Window>);

impl Windows {
    /// Opens the window of each person on their profile folder, in the order of
    /// [`Person::BOTH`].
    pub fn open(folders: [&Path; 2]) -> Self {
        Self(folders.into_iter().map(Window::open).collect())
    }

    /// Waits until the page of `who` answers `seen`, while both windows run, and
    /// gives the answer. An `Err` of `seen` says what is missing, and never a
    /// secret: it is in the message when the time is over.
    pub async fn until<T>(
        &mut self,
        who: Person,
        seen: impl Fn(&Drawn<'_>) -> Result<T, String>,
    ) -> T {
        let end = Instant::now() + STEP_WAIT;
        loop {
            for window in &mut self.0 {
                window.draw();
            }
            let window = &self.0[who as usize];
            let missing = match seen(&Drawn::of(&window.html)) {
                Ok(answer) => return answer,
                Err(missing) => missing,
            };
            if tokio::time::timeout_at(end, self.work()).await.is_err() {
                let shown = self.0[who as usize].shown();
                panic!("{who:?}: {missing} after {STEP_WAIT:?}; the window shows: {shown}");
            }
        }
    }

    /// Lets both windows run until `done` answers `true`, for at most `wait`.
    /// Gives `false` when the time is over first.
    pub async fn settles(&mut self, wait: Duration, done: impl Fn() -> bool) -> bool {
        let end = Instant::now() + wait;
        while !done() {
            let now = Instant::now();
            if now >= end {
                return false;
            }
            let _ = tokio::time::timeout_at(end.min(now + LOOK), self.work()).await;
            for window in &mut self.0 {
                window.draw();
            }
        }
        true
    }

    /// Waits until one of the pages has something to draw.
    async fn work(&mut self) {
        let mut pages: Vec<Pin<Box<dyn Future<Output = ()> + '_>>> = Vec::new();
        for window in &mut self.0 {
            pages.push(Box::pin(window.page.wait_for_work()));
        }
        std::future::poll_fn(|context| {
            let ready = pages
                .iter_mut()
                .any(|page| page.as_mut().poll(context).is_ready());
            if ready {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }

    /// Waits until a part of the page of `who` has exactly the words `text`.
    pub async fn shows(&mut self, who: Person, text: &str) {
        self.until(who, |page| said(page, text)).await;
    }

    /// `who` types `fields` and presses the button `named`: waits until a person
    /// could press it and its form has exactly these fields, then sends the page
    /// the submit that the window would send.
    pub async fn press(&mut self, who: Person, named: Named<'_>, fields: &[(&str, &str)]) {
        let form = self
            .until(who, |page| {
                let form = page.button(named)?;
                let typed = fields.iter().map(|(name, _)| *name).collect();
                if page.fields(form) == typed {
                    Ok(form.to_owned())
                } else {
                    Err(format!("{named:?} has the fields {:?}", page.fields(form)))
                }
            })
            .await;
        let window = &mut self.0[who as usize];
        let element = window.elements.with_id(&form);
        let stopped = hand(&window.page, "submit", element, form_data(fields));
        assert!(stopped, "the submit of {form} would leave the page");
        window.draw();
    }
}

/// `Ok` when a part of `page` has exactly the words `text`.
fn said(page: &Drawn<'_>, text: &str) -> Result<(), String> {
    if page.says(text) {
        Ok(())
    } else {
        Err(format!("no {text:?}"))
    }
}
