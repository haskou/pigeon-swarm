// SPDX-License-Identifier: AGPL-3.0-only
//! The per-platform parts of [`super`]: the duplicate of standard input and the
//! switch that turns the echo of a terminal off. The only file of the module
//! with platform `cfg`.

#[cfg(unix)]
pub(super) use unix::{EchoOff, duplicate_stdin};

#[cfg(not(unix))]
pub(super) use other::{EchoOff, duplicate_stdin};

#[cfg(unix)]
mod unix {
    use std::{fs::File, io, os::fd::AsFd as _};

    use rustix::termios::{
        LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
    };

    use crate::terminal::TerminalError;

    /// A copy of the standard input descriptor, as a file nobody buffers.
    pub fn duplicate_stdin() -> io::Result<File> {
        io::stdin().as_fd().try_clone_to_owned().map(File::from)
    }

    /// The terminal of a file with echo, signals and line editing off. The
    /// previous state is put back by [`EchoOff::restore`] or, failing that, when
    /// the value drops (an error path, a panic that unwinds).
    pub struct EchoOff<'file> {
        file: &'file File,
        saved: Option<Termios>,
    }

    impl<'file> EchoOff<'file> {
        /// Switches `file`, a terminal, to non-canonical mode without echo. Typed
        /// ahead input is discarded, so a line typed before the prompt is not
        /// taken as the answer. Reads return one byte at a time (`VMIN = 1`).
        pub fn enter(file: &'file File) -> Result<Self, TerminalError> {
            let saved = tcgetattr(file.as_fd()).map_err(io::Error::from)?;
            let mut hidden = saved.clone();
            hidden.local_modes.remove(
                LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG | LocalModes::ECHONL,
            );
            hidden.special_codes[SpecialCodeIndex::VMIN] = 1;
            hidden.special_codes[SpecialCodeIndex::VTIME] = 0;
            tcsetattr(file.as_fd(), OptionalActions::Flush, &hidden).map_err(io::Error::from)?;
            Ok(Self {
                file,
                saved: Some(saved),
            })
        }

        /// Puts the terminal back and reports a failure to do so.
        pub fn restore(mut self) -> io::Result<()> {
            self.put_back()
        }

        fn put_back(&mut self) -> io::Result<()> {
            match self.saved.take() {
                Some(saved) => tcsetattr(self.file.as_fd(), OptionalActions::Now, &saved)
                    .map_err(io::Error::from),
                None => Ok(()),
            }
        }
    }

    impl Drop for EchoOff<'_> {
        fn drop(&mut self) {
            // Nothing can report an error from a destructor; the explicit
            // `restore` is the path that does.
            let _ = self.put_back();
        }
    }
}

#[cfg(not(unix))]
mod other {
    use std::{fs::File, io};

    use crate::terminal::TerminalError;

    /// A copy of the standard input handle, as a file nobody buffers.
    #[cfg(windows)]
    pub fn duplicate_stdin() -> io::Result<File> {
        use std::os::windows::io::AsHandle as _;
        io::stdin().as_handle().try_clone_to_owned().map(File::from)
    }

    /// Targets without a standard input (`wasm32`).
    #[cfg(not(windows))]
    pub fn duplicate_stdin() -> io::Result<File> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// There is no safe way to turn the echo of a console off here.
    pub struct EchoOff;

    impl EchoOff {
        /// Always [`TerminalError::HiddenInputUnsupported`].
        pub fn enter(_file: &File) -> Result<Self, TerminalError> {
            Err(TerminalError::HiddenInputUnsupported)
        }

        /// Nothing was changed, so nothing is put back.
        #[expect(clippy::unused_self, reason = "the same call as on unix")]
        #[expect(clippy::unnecessary_wraps, reason = "the same call as on unix")]
        pub fn restore(self) -> io::Result<()> {
            Ok(())
        }
    }
}
