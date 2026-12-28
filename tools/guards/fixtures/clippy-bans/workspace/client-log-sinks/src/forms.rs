// SPDX-License-Identifier: AGPL-3.0-only
//! The planted uses of the log sink block of `pigeon-client`: one function each, in the order of
//! `client-log-sinks-planted.txt`, each a call.

use tracing::{Dispatch, Subscriber};
use tracing_subscriber::util::SubscriberInitExt;

pub fn subscriber_set_default(s: impl Subscriber + Send + Sync + 'static) { let _ = tracing::subscriber::set_default(s); }
pub fn dispatcher_set_global_default(d: Dispatch) { let _ = tracing::dispatcher::set_global_default(d); }
pub fn dispatcher_set_default(d: &Dispatch) { let _ = tracing::dispatcher::set_default(d); }
pub fn init_ext_init(s: impl SubscriberInitExt) { s.init(); }
pub fn init_ext_try_init(s: impl SubscriberInitExt) { let _ = s.try_init(); }
pub fn init_ext_set_default(s: impl SubscriberInitExt) { let _ = s.set_default(); }
pub fn fmt_init() { tracing_subscriber::fmt::init(); }
pub fn fmt_try_init() { let _ = tracing_subscriber::fmt::try_init(); }
pub fn builder_init() { tracing_subscriber::fmt::Subscriber::builder().init(); }
pub fn builder_try_init() { let _ = tracing_subscriber::fmt::Subscriber::builder().try_init(); }
pub fn log_tracer_init() { let _ = tracing_log::LogTracer::init(); }
pub fn log_tracer_init_with_filter() { let _ = tracing_log::LogTracer::init_with_filter(log::LevelFilter::Off); }
pub fn dispatcher_with_default(d: &Dispatch) { tracing::dispatcher::with_default(d, || ()); }
pub fn log_tracer_builder_init() { let _ = tracing_log::LogTracer::builder().init(); }
pub fn log_set_logger(l: &'static dyn log::Log) { let _ = log::set_logger(l); }
pub fn log_set_boxed_logger(l: Box<dyn log::Log>) { let _ = log::set_boxed_logger(l); }
