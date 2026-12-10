//! Callback registration order, partial-failure rollback and reverse-order
//! unregistration (#111).
//!
//! `DriverEntry` registers the callbacks after `FltRegisterFilter` (#110)
//! in [`REGISTRATION_ORDER`]. If one fails, every callback already
//! registered is removed again in reverse order and the failure is
//! returned, so the driver never runs with half its callbacks. Unload
//! (development builds only) removes them in reverse order too.

#![forbid(unsafe_code)]

/// Altitude of the object (handle) callbacks. It must be unique among
/// `ObRegisterCallbacks` users and matches the minifilter's test altitude.
pub const OBJECT_CALLBACK_ALTITUDE: &str = "365100";

/// Altitude of the optional registry callback.
pub const REGISTRY_CALLBACK_ALTITUDE: &str = "365100";

/// One kernel callback registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallbackKind {
    /// `PsSetCreateProcessNotifyRoutineEx2(PsCreateProcessNotifySubsystems)`.
    ProcessNotify,
    /// `PsSetLoadImageNotifyRoutineEx(PS_IMAGE_NOTIFY_CONFLICTING_ARCHITECTURE)`.
    ImageNotify,
    /// Thread creation notify routine.
    ThreadNotify,
    /// `ObRegisterCallbacks` for process and thread objects.
    ObjectCallbacks,
    /// `CmRegisterCallbackEx` (optional).
    RegistryCallback,
}

/// The order `DriverEntry` registers callbacks in. The process callback is
/// first so the context table is populated before image, thread and handle
/// events need it.
pub const REGISTRATION_ORDER: [CallbackKind; 5] = [
    CallbackKind::ProcessNotify,
    CallbackKind::ImageNotify,
    CallbackKind::ThreadNotify,
    CallbackKind::ObjectCallbacks,
    CallbackKind::RegistryCallback,
];

/// The kernel registration calls, so the order and rollback can be tested
/// without a kernel.
pub trait CallbackApi {
    /// Registers one callback. `Err` carries the `NTSTATUS`.
    ///
    /// # Errors
    ///
    /// The failing `NTSTATUS`.
    fn register(&mut self, kind: CallbackKind) -> Result<(), i32>;
    /// Removes one registered callback.
    fn unregister(&mut self, kind: CallbackKind);
}

/// A registration that failed and was rolled back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistrationError {
    /// The callback whose registration failed.
    pub kind: CallbackKind,
    /// Its `NTSTATUS`.
    pub status: i32,
}

/// The set of callbacks currently registered, in registration order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Registered {
    kinds: [Option<CallbackKind>; 5],
    len: usize,
}

impl Registered {
    /// No callbacks registered.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            kinds: [None; 5],
            len: 0,
        }
    }

    /// The registered callbacks, in registration order.
    pub fn kinds(&self) -> impl DoubleEndedIterator<Item = CallbackKind> + '_ {
        self.kinds.iter().take(self.len).filter_map(|k| *k)
    }

    fn push(&mut self, kind: CallbackKind) {
        if let Some(slot) = self.kinds.get_mut(self.len) {
            *slot = Some(kind);
            self.len += 1;
        }
    }

    /// Removes every registered callback in reverse order and empties the set.
    pub fn unregister_all(&mut self, api: &mut impl CallbackApi) {
        while self.len > 0 {
            self.len -= 1;
            if let Some(kind) = self.kinds.get_mut(self.len).and_then(Option::take) {
                api.unregister(kind);
            }
        }
    }
}

/// Registers every callback in [`REGISTRATION_ORDER`], skipping the
/// registry callback when `with_registry` is `false`.
///
/// # Errors
///
/// The first failure, after every earlier registration was rolled back in
/// reverse order.
pub fn register_all(
    api: &mut impl CallbackApi,
    with_registry: bool,
) -> Result<Registered, RegistrationError> {
    let mut done = Registered::default();
    for kind in REGISTRATION_ORDER {
        if kind == CallbackKind::RegistryCallback && !with_registry {
            continue;
        }
        if let Err(status) = api.register(kind) {
            done.unregister_all(api);
            return Err(RegistrationError { kind, status });
        }
        done.push(kind);
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[derive(Default)]
    struct Mock {
        fail_on: Option<CallbackKind>,
        log: Vec<(bool, CallbackKind)>,
    }

    impl CallbackApi for Mock {
        fn register(&mut self, kind: CallbackKind) -> Result<(), i32> {
            if self.fail_on == Some(kind) {
                return Err(-1_073_741_790); // STATUS_ACCESS_DENIED
            }
            self.log.push((true, kind));
            Ok(())
        }
        fn unregister(&mut self, kind: CallbackKind) {
            self.log.push((false, kind));
        }
    }

    #[test]
    fn registers_in_order_and_unregisters_in_reverse() {
        let mut api = Mock::default();
        let mut reg = register_all(&mut api, true).unwrap();
        assert_eq!(reg.kinds().collect::<Vec<_>>(), REGISTRATION_ORDER.to_vec());
        reg.unregister_all(&mut api);
        let removed: Vec<_> = api
            .log
            .iter()
            .filter(|(r, _)| !r)
            .map(|(_, k)| *k)
            .collect();
        let mut expected = REGISTRATION_ORDER.to_vec();
        expected.reverse();
        assert_eq!(removed, expected);
        assert_eq!(reg.kinds().count(), 0);
    }

    #[test]
    fn partial_failure_rolls_back_in_reverse() {
        let mut api = Mock {
            fail_on: Some(CallbackKind::ObjectCallbacks),
            ..Mock::default()
        };
        let err = register_all(&mut api, true).unwrap_err();
        assert_eq!(err.kind, CallbackKind::ObjectCallbacks);
        assert_eq!(
            api.log,
            [
                (true, CallbackKind::ProcessNotify),
                (true, CallbackKind::ImageNotify),
                (true, CallbackKind::ThreadNotify),
                (false, CallbackKind::ThreadNotify),
                (false, CallbackKind::ImageNotify),
                (false, CallbackKind::ProcessNotify),
            ]
        );
    }

    #[test]
    fn registry_callback_is_optional() {
        let mut api = Mock {
            fail_on: Some(CallbackKind::RegistryCallback),
            ..Mock::default()
        };
        let reg = register_all(&mut api, false).unwrap();
        assert_eq!(reg.kinds().count(), 4);
        assert!(
            register_all(
                &mut Mock {
                    fail_on: Some(CallbackKind::RegistryCallback),
                    ..Mock::default()
                },
                true
            )
            .is_err()
        );
    }
}
