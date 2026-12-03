//! Local support passphrase input. Change only stdin's terminal mode.
#![allow(unsafe_code)]

use std::io::{self, IsTerminal, Read as _, Write as _};
use zeroize::Zeroizing;

/// Reads one passphrase from the interactive terminal with echo disabled.
///
/// # Errors
///
/// Returns an error when stdin is redirected, the terminal cannot be configured,
/// or input is cancelled, incomplete, invalid UTF-8 or over 4 KiB.
pub fn prompt_passphrase() -> io::Result<Zeroizing<String>> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        return Err(io::Error::other(
            "interactive terminal required (or use --password-file)",
        ));
    }
    let input = stdin.lock();
    let _mode = TerminalMode::hide_input()?;
    let mut out = io::stderr().lock();
    write!(out, "Support bundle passphrase (at least 12 characters): ")?;
    out.flush()?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(4096));
    for byte in input.bytes() {
        match byte? {
            b'\n' | b'\r' => {
                writeln!(out)?;
                let value = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
                return Ok(Zeroizing::new(value.to_owned()));
            }
            3 | 4 => {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "input cancelled",
                ));
            }
            8 | 127 => {
                // Remove one UTF-8 character, including continuation bytes.
                while bytes.pop().is_some_and(|b| b & 0xc0 == 0x80) {}
            }
            byte if bytes.len() < 4096 => bytes.push(byte),
            _ => return Err(io::Error::other("passphrase input exceeds 4 KiB")),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "incomplete passphrase",
    ))
}

#[cfg(unix)]
struct TerminalMode(libc::termios);

#[cfg(unix)]
impl TerminalMode {
    fn hide_input() -> io::Result<Self> {
        let mut original = std::mem::MaybeUninit::uninit();
        // SAFETY: tcgetattr writes a complete termios into this buffer on success.
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, original.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: tcgetattr above succeeded.
        let original = unsafe { original.assume_init() };
        let mut hidden = original;
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG);
        hidden.c_cc[libc::VMIN] = 1;
        hidden.c_cc[libc::VTIME] = 0;
        // SAFETY: hidden was initialized from this terminal's current mode.
        if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &hidden) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(original))
    }
}

#[cfg(unix)]
impl Drop for TerminalMode {
    fn drop(&mut self) {
        // SAFETY: self.0 is the original mode read from stdin.
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &self.0) };
    }
}

#[cfg(windows)]
struct TerminalMode(u32);

#[cfg(windows)]
impl TerminalMode {
    fn hide_input() -> io::Result<Self> {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, GetConsoleMode,
            SetConsoleMode,
        };
        let handle = io::stdin().as_raw_handle();
        let mut original = 0;
        // SAFETY: stdin supplies a borrowed handle and original is writable.
        if unsafe { GetConsoleMode(handle, &mut original) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let hidden = original & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
        // SAFETY: the queried console handle remains open for the process's stdin.
        if unsafe { SetConsoleMode(handle, hidden) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(original))
    }
}

#[cfg(windows)]
impl Drop for TerminalMode {
    fn drop(&mut self) {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::System::Console::{FlushConsoleInputBuffer, SetConsoleMode};
        let handle = io::stdin().as_raw_handle();
        // SAFETY: stdin still owns the console handle. Discard pending password
        // input before restoring the mode, including after cancellation or overflow.
        unsafe {
            FlushConsoleInputBuffer(handle);
            SetConsoleMode(handle, self.0);
        }
    }
}
