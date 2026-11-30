use crate::error::{AppError, ErrorCode};
pub use crate::state::{ConnectionMode, ConnectionState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Trigger {
    UserConnect,
    UserDisconnect,
    UserSwitch,
    UserDismiss,
    EngineReady,
    VerifyOk,
    VerifyFailed,
    PreflightOrStartFailed,
    TeardownVerified,
    TeardownIncomplete,
    EngineCrashOrWatchdog,
    SwitchOk,
    SwitchFailed,
    RepairSucceeded,
}

impl Trigger {
    pub const ALL: &'static [Trigger] = &[
        Trigger::UserConnect,
        Trigger::UserDisconnect,
        Trigger::UserSwitch,
        Trigger::UserDismiss,
        Trigger::EngineReady,
        Trigger::VerifyOk,
        Trigger::VerifyFailed,
        Trigger::PreflightOrStartFailed,
        Trigger::TeardownVerified,
        Trigger::TeardownIncomplete,
        Trigger::EngineCrashOrWatchdog,
        Trigger::SwitchOk,
        Trigger::SwitchFailed,
        Trigger::RepairSucceeded,
    ];
}

pub fn try_transition(
    from: ConnectionState,
    to: ConnectionState,
    trigger: Trigger,
) -> Result<ConnectionState, AppError> {
    use ConnectionState as S;
    use Trigger as T;

    let allowed = matches!(
        (from, to, trigger),
        (S::Disconnected, S::Connecting, T::UserConnect)
            | (S::Connecting, S::Verifying, T::EngineReady)
            | (S::Connecting, S::Failed, T::PreflightOrStartFailed)
            | (S::Connecting, S::Disconnecting, T::UserDisconnect)
            | (S::Verifying, S::Connected, T::VerifyOk)
            | (S::Verifying, S::Failed, T::VerifyFailed)
            | (S::Verifying, S::Disconnecting, T::UserDisconnect)
            | (S::Connected, S::Disconnecting, T::UserDisconnect)
            | (S::Connected, S::Failed, T::EngineCrashOrWatchdog)
            | (S::Connected, S::Switching, T::UserSwitch)
            | (S::Disconnecting, S::Disconnected, T::TeardownVerified)
            | (S::Disconnecting, S::Failed, T::TeardownIncomplete)
            | (S::Switching, S::Connected, T::SwitchOk)
            | (S::Switching, S::Failed, T::SwitchFailed)
            | (S::Failed, S::Connecting, T::UserConnect)
            | (
                S::Failed,
                S::Disconnected,
                T::UserDismiss | T::RepairSucceeded
            )
    );

    if allowed {
        Ok(to)
    } else {
        Err(AppError::new(ErrorCode::Internal).with_param("reason", "invalid state transition"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn exhaustive_7x7_state_pair_check() {
        let expected_pairs: BTreeSet<(ConnectionState, ConnectionState)> = [
            (ConnectionState::Disconnected, ConnectionState::Connecting),
            (ConnectionState::Connecting, ConnectionState::Verifying),
            (ConnectionState::Connecting, ConnectionState::Failed),
            (ConnectionState::Connecting, ConnectionState::Disconnecting),
            (ConnectionState::Verifying, ConnectionState::Connected),
            (ConnectionState::Verifying, ConnectionState::Failed),
            (ConnectionState::Verifying, ConnectionState::Disconnecting),
            (ConnectionState::Connected, ConnectionState::Disconnecting),
            (ConnectionState::Connected, ConnectionState::Failed),
            (ConnectionState::Connected, ConnectionState::Switching),
            (
                ConnectionState::Disconnecting,
                ConnectionState::Disconnected,
            ),
            (ConnectionState::Disconnecting, ConnectionState::Failed),
            (ConnectionState::Switching, ConnectionState::Connected),
            (ConnectionState::Switching, ConnectionState::Failed),
            (ConnectionState::Failed, ConnectionState::Connecting),
            (ConnectionState::Failed, ConnectionState::Disconnected),
        ]
        .into_iter()
        .collect();

        for &from in ConnectionState::ALL {
            for &to in ConnectionState::ALL {
                let any_ok = Trigger::ALL
                    .iter()
                    .any(|&trig| try_transition(from, to, trig).is_ok());
                assert_eq!(
                    any_ok,
                    expected_pairs.contains(&(from, to)),
                    "mismatch for ({from}, {to})"
                );
            }
        }
    }
}
