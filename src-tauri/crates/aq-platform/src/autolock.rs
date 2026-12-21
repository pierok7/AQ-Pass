use std::time::{Duration, Instant};

/// Default idle auto-lock timeout (300 seconds = 5 minutes, ADR-001).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 300;

/// Win32 message identifier for Windows Terminal Services session state notifications.
pub const WM_WTSSESSION_CHANGE: u32 = 0x02B1;

/// Win32 `wParam` value indicating the console session was disconnected.
pub const WTS_CONSOLE_DISCONNECT: u32 = 0x2;

/// Win32 `wParam` value indicating the user session has logged off.
pub const WTS_SESSION_LOGOFF: u32 = 0x6;

/// Win32 `wParam` value indicating the user session has been locked (`Win+L`).
pub const WTS_SESSION_LOCK: u32 = 0x7;

/// Win32 message identifier for power management broadcasts.
pub const WM_POWERBROADCAST: u32 = 0x0218;

/// Win32 `wParam` value indicating the system is suspending operation.
pub const PBT_APMSUSPEND: u32 = 0x0004;

/// Configurable vault auto-lock policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoLockPolicy {
    /// Idle timeout in seconds before automatic vault lock (0 disables idle timeout).
    pub idle_timeout_secs: u64,
    /// When `true`, OS session lock (`WTS_SESSION_LOCK`) or logoff (`WTS_SESSION_LOGOFF`)
    /// triggers immediate vault lock.
    pub lock_on_os_session_lock: bool,
}

impl Default for AutoLockPolicy {
    fn default() -> Self {
        Self {
            idle_timeout_secs: DEFAULT_IDLE_TIMEOUT_SECS,
            lock_on_os_session_lock: true,
        }
    }
}

/// OS session lifecycle event relevant to immediate vault locking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsSessionEvent {
    SessionLock,
    SessionLogoff,
    ConsoleDisconnect,
    Suspend,
    Other(u32),
}

impl OsSessionEvent {
    /// Decodes a raw Windows window-procedure message `(msg, wparam)` into an `OsSessionEvent`.
    /// Returns `None` for messages other than `WM_WTSSESSION_CHANGE` or `WM_POWERBROADCAST`
    /// (`PBT_APMSUSPEND`).
    pub fn from_win32_message(msg: u32, wparam: usize) -> Option<Self> {
        let code = wparam as u32;
        match msg {
            WM_WTSSESSION_CHANGE => match code {
                WTS_SESSION_LOCK => Some(Self::SessionLock),
                WTS_SESSION_LOGOFF => Some(Self::SessionLogoff),
                WTS_CONSOLE_DISCONNECT => Some(Self::ConsoleDisconnect),
                other => Some(Self::Other(other)),
            },
            WM_POWERBROADCAST if code == PBT_APMSUSPEND => Some(Self::Suspend),
            _ => None,
        }
    }
}

/// Reason why the vault must be locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockReason {
    IdleTimeout,
    OsSessionLock,
    OsSessionLogoff,
    Manual,
}

/// Tracks user activity and OS session lock/logoff events to decide when to lock the vault.
#[derive(Debug, Clone)]
pub struct AutoLockMonitor {
    policy: AutoLockPolicy,
    last_activity: Instant,
    forced_lock_reason: Option<LockReason>,
}

impl AutoLockMonitor {
    pub fn new(policy: AutoLockPolicy, now: Instant) -> Self {
        Self {
            policy,
            last_activity: now,
            forced_lock_reason: None,
        }
    }

    pub fn with_default_policy(now: Instant) -> Self {
        Self::new(AutoLockPolicy::default(), now)
    }

    pub fn policy(&self) -> &AutoLockPolicy {
        &self.policy
    }

    pub fn set_policy(&mut self, policy: AutoLockPolicy) {
        self.policy = policy;
    }

    /// Records a user interaction timestamp (resets the idle timer).
    pub fn record_activity(&mut self, now: Instant) {
        if now >= self.last_activity {
            self.last_activity = now;
        }
    }

    /// Processes an OS session event. When `lock_on_os_session_lock` is enabled,
    /// `SessionLock` and `SessionLogoff` immediately arm a forced lock.
    pub fn handle_os_session_event(&mut self, event: OsSessionEvent) -> Option<LockReason> {
        if !self.policy.lock_on_os_session_lock {
            return None;
        }
        let reason = match event {
            OsSessionEvent::SessionLock
            | OsSessionEvent::ConsoleDisconnect
            | OsSessionEvent::Suspend => Some(LockReason::OsSessionLock),
            OsSessionEvent::SessionLogoff => Some(LockReason::OsSessionLogoff),
            OsSessionEvent::Other(_) => None,
        };
        if let Some(r) = reason {
            self.forced_lock_reason = Some(r);
        }
        reason
    }

    /// Convenience adapter for raw Windows `WM_WTSSESSION_CHANGE` messages.
    pub fn handle_win32_message(&mut self, msg: u32, wparam: usize) -> Option<LockReason> {
        let event = OsSessionEvent::from_win32_message(msg, wparam)?;
        self.handle_os_session_event(event)
    }

    /// Explicitly marks the monitor as requiring an immediate manual lock.
    pub fn trigger_manual_lock(&mut self) {
        self.forced_lock_reason = Some(LockReason::Manual);
    }

    /// Evaluates whether the vault should lock at timestamp `now`.
    pub fn should_lock(&self, now: Instant) -> Option<LockReason> {
        if let Some(reason) = self.forced_lock_reason {
            return Some(reason);
        }
        if self.policy.idle_timeout_secs > 0 {
            let idle_limit = Duration::from_secs(self.policy.idle_timeout_secs);
            if now.saturating_duration_since(self.last_activity) >= idle_limit {
                return Some(LockReason::IdleTimeout);
            }
        }
        None
    }

    /// Resets the monitor state after the user unlocks the vault again.
    pub fn reset_after_unlock(&mut self, now: Instant) {
        self.forced_lock_reason = None;
        self.last_activity = now;
    }
}
