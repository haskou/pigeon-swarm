// SPDX-License-Identifier: AGPL-3.0-only
//! The guard-exception port of the task: `mach_port_allocate`, `mach_port_insert_right`,
//! `task_set_exception_ports` and `mach_msg` of `libSystem`, declared by hand from the macOS
//! SDK's `usr/include/mach` headers (`libc` declares none of them; its `mach_task_self` is
//! deprecated). Every Mach name and right is an `unsigned int` (`natural_t`), behaviour and
//! flavor are `int`, a status is a `kern_return_t` (`int`, 0 = `KERN_SUCCESS`). For the tests,
//! `mach_port_construct` and `mach_port_destroy` make a guard violation.

use crate::process::{GUARD_EXIT_STATUS, InstallOnce};
use std::ffi::{c_int, c_uint};
use std::io;

/// `mach_port_t`, `mach_port_name_t`, `mach_port_right_t`, `mach_msg_type_name_t`,
/// `exception_mask_t`, `mach_msg_size_t`, `mach_msg_timeout_t`: `natural_t`.
type Natural = c_uint;
/// `kern_return_t` and `mach_msg_return_t`.
type KernReturn = c_int;

/// `KERN_SUCCESS`.
const KERN_SUCCESS: KernReturn = 0;
/// `MACH_PORT_RIGHT_RECEIVE` of `mach/port.h`.
const MACH_PORT_RIGHT_RECEIVE: Natural = 1;
/// `MACH_MSG_TYPE_MAKE_SEND` of `mach/message.h`.
const MACH_MSG_TYPE_MAKE_SEND: Natural = 20;
/// `EXC_MASK_GUARD` of `mach/exception_types.h` (`1 << EXC_GUARD`, `EXC_GUARD` = 12). Only this
/// mask: `EXC_MASK_CRASH` and `EXC_MASK_CORPSE_NOTIFY` stay with the system.
pub(crate) const EXC_MASK_GUARD: Natural = 1 << 12;
/// `EXCEPTION_DEFAULT` of `mach/exception_types.h`: the message names the thread and the task,
/// carries no thread state.
const EXCEPTION_DEFAULT: c_int = 1;
/// `THREAD_STATE_NONE` of `mach/arm/thread_status.h`.
#[cfg(target_arch = "aarch64")]
const THREAD_STATE_NONE: c_int = 5;
/// `THREAD_STATE_NONE` of `mach/i386/thread_status.h`.
#[cfg(target_arch = "x86_64")]
const THREAD_STATE_NONE: c_int = 13;
/// `MACH_RCV_MSG` of `mach/message.h`.
const MACH_RCV_MSG: c_int = 2;
/// `MACH_MSG_TIMEOUT_NONE` and `MACH_PORT_NULL`.
const NONE: Natural = 0;

/// `mach_msg_header_t` of `mach/message.h`.
#[repr(C)]
struct MessageHeader {
    bits: Natural,
    size: Natural,
    remote_port: Natural,
    local_port: Natural,
    voucher_port: Natural,
    id: c_int,
}

/// A receive buffer: the header and room for the body of an exception message (the message is
/// never parsed; a larger one makes `mach_msg` return an error, which ends the process too).
#[repr(C)]
struct ReceiveBuffer {
    header: MessageHeader,
    body: [u8; 1024],
}

/// `mach_port_options_t` of `mach/port.h`: flags, the queue limit, and a 16-byte union.
#[cfg(any(test, feature = "test-support"))]
#[repr(C)]
struct PortOptions {
    flags: u32,
    queue_limit: u32,
    reserved: [u64; 2],
}

/// `MPO_CONTEXT_AS_GUARD | MPO_STRICT` of `mach/port.h` (0x01 and 0x20), written as one value.
#[cfg(any(test, feature = "test-support"))]
const MPO_STRICT_CONTEXT_GUARD: u32 = 0x21;

unsafe extern "C" {
    static mut mach_task_self_: Natural;
    fn mach_port_allocate(task: Natural, right: Natural, name: *mut Natural) -> KernReturn;
    fn mach_port_insert_right(
        task: Natural,
        name: Natural,
        poly: Natural,
        poly_poly: Natural,
    ) -> KernReturn;
    fn task_set_exception_ports(
        task: Natural,
        exception_mask: Natural,
        new_port: Natural,
        behavior: c_int,
        new_flavor: c_int,
    ) -> KernReturn;
    fn mach_msg(
        message: *mut MessageHeader,
        option: c_int,
        send_size: Natural,
        receive_size: Natural,
        receive_name: Natural,
        timeout: Natural,
        notify: Natural,
    ) -> KernReturn;
    #[cfg(any(test, feature = "test-support"))]
    fn mach_port_construct(
        task: Natural,
        options: *mut PortOptions,
        context: usize,
        name: *mut Natural,
    ) -> KernReturn;
    #[cfg(any(test, feature = "test-support"))]
    fn mach_port_destroy(task: Natural, name: Natural) -> KernReturn;
}

/// The install of this process's guard-exception port: once, and "installed" only after it
/// completed.
static GUARD_PORT: InstallOnce = InstallOnce::new();

/// The receive buffer's size fits a `mach_msg_size_t`, so the conversion below never falls back.
const _: () = assert!(size_of::<ReceiveBuffer>() <= Natural::MAX as usize);

fn this_task() -> Natural {
    // SAFETY: `mach_task_self_` (declared `static mut`, as `mach/mach_init.h` declares it
    // non-const) is set by `libSystem` before `main` and set again only in the child of a `fork`
    // (this process never forks without `exec`); a read of the `natural_t` through a raw pointer
    // is what the `mach_task_self()` macro of `mach/mach_init.h` does, and makes no reference.
    unsafe { (&raw const mach_task_self_).read() }
}

pub(crate) fn checked(status: KernReturn, call: &str) -> io::Result<()> {
    if status == KERN_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::other(format!("{call} failed with {status}")))
    }
}

pub(crate) fn exit_on_guard_exceptions() -> io::Result<()> {
    GUARD_PORT.run(install_guard_port)
}

/// The install itself: a receive right, a send right made from it, the waiting thread, and the
/// port set for `EXC_MASK_GUARD`. Run once per process by [`GUARD_PORT`].
fn install_guard_port() -> io::Result<()> {
    let task = this_task();
    let mut port: Natural = NONE;
    // SAFETY: `task` is this task's own port, `port` is a valid place for the one name the call
    // writes.
    let allocated = unsafe { mach_port_allocate(task, MACH_PORT_RIGHT_RECEIVE, &raw mut port) };
    checked(allocated, "mach_port_allocate")?;
    // SAFETY: `port` names the receive right just allocated in this task; making a send right
    // from it is the documented way to hand the port to `task_set_exception_ports`.
    let inserted = unsafe { mach_port_insert_right(task, port, port, MACH_MSG_TYPE_MAKE_SEND) };
    checked(inserted, "mach_port_insert_right")?;
    std::thread::Builder::new()
        .name("pigeon-guard-exceptions".to_owned())
        .spawn(move || wait_and_exit(port))?;
    // SAFETY: `task` is this task's own port and `port` holds a receive and a send right of
    // this task; the behaviour and flavor are values the headers define.
    let set = unsafe {
        task_set_exception_ports(
            task,
            EXC_MASK_GUARD,
            port,
            EXCEPTION_DEFAULT,
            THREAD_STATE_NONE,
        )
    };
    checked(set, "task_set_exception_ports")
}

/// Blocks until any message arrives on `port` (or the receive fails), then ends the process.
fn wait_and_exit(port: Natural) -> ! {
    let mut buffer = ReceiveBuffer {
        header: MessageHeader {
            bits: 0,
            size: 0,
            remote_port: NONE,
            local_port: NONE,
            voucher_port: NONE,
            id: 0,
        },
        body: [0; 1024],
    };
    // Never larger than the buffer: a failed conversion (excluded at compile time above) would
    // give 0, so the receive fails (`MACH_RCV_TOO_LARGE`) and the process ends below.
    let size = Natural::try_from(size_of::<ReceiveBuffer>()).unwrap_or(0);
    // SAFETY: `buffer` is a writable `mach_msg_header_t` followed by `size - header` bytes, and
    // `size` is at most the size of that buffer; `port` is a receive right of this task. The
    // answer is not read: any return ends the process below.
    let _ = unsafe {
        mach_msg(
            &raw mut buffer.header,
            MACH_RCV_MSG,
            0,
            size,
            port,
            NONE,
            NONE,
        )
    };
    // SAFETY: `_exit` takes any status and does not return; no lock is held here.
    unsafe { libc::_exit(GUARD_EXIT_STATUS) }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn violate_a_port_guard() {
    let task = this_task();
    let mut options = PortOptions {
        flags: MPO_STRICT_CONTEXT_GUARD,
        queue_limit: 0,
        reserved: [0; 2],
    };
    let mut port: Natural = NONE;
    // SAFETY: `options` is a valid `mach_port_options_t`, `port` a valid place for the one name
    // the call writes; the context is the guard value.
    let constructed = unsafe { mach_port_construct(task, &raw mut options, 0x1234, &raw mut port) };
    assert_eq!(constructed, KERN_SUCCESS, "mach_port_construct");
    // SAFETY: `port` names a port of this task; destroying a guarded port without its guard is
    // the violation this function exists to make.
    let _ = unsafe { mach_port_destroy(task, port) };
}
