//! Windows OS session & idle event listeners (ADR-002 CRIT-01).
//!
//! - `start_windows_session_listener`: spawns a dedicated Win32 message-only window (`HWND_MESSAGE`)
//!   registered with `WTSRegisterSessionNotification(..., NOTIFY_FOR_THIS_SESSION)` to receive
//!   `WM_WTSSESSION_CHANGE` (`WTS_SESSION_LOCK`, `WTS_SESSION_LOGOFF`, `WTS_CONSOLE_DISCONNECT`)
//!   and `WM_POWERBROADCAST` (`PBT_APMSUSPEND`) even when the app window is minimized or unfocused.
//! - `get_os_idle_seconds`: queries `GetLastInputInfo` + `GetTickCount` (wrapping `u32` delta)
//!   for real OS-wide inactivity independent of WebView DOM focus.

use crate::autolock::OsSessionEvent;
use crate::error::PlatformError;

/// Handle controlling the lifetime of the background Windows session listener thread.
///
/// Dropping this handle posts `WM_CLOSE` to the hidden message-only window and joins the
/// background thread for a clean shutdown.
pub struct SessionListenerHandle {
    #[cfg(windows)]
    hwnd: isize,
    #[cfg(windows)]
    thread: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for SessionListenerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionListenerHandle")
            .field("active", &true)
            .finish()
    }
}

#[cfg(windows)]
impl Drop for SessionListenerHandle {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};

        if self.hwnd != 0 {
            // SAFETY: `self.hwnd` is a valid message-only window created by the listener thread.
            unsafe {
                let _ = PostMessageW(self.hwnd as HWND, WM_CLOSE, 0, 0);
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Starts a background Windows message-only window listener for OS session lock, logoff,
/// console disconnect, and system suspend events.
#[cfg(windows)]
pub fn start_windows_session_listener<F>(on_event: F) -> Result<SessionListenerHandle, PlatformError>
where
    F: Fn(OsSessionEvent) + Send + 'static,
{
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;

    use windows_sys::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Power::{
        RegisterSuspendResumeNotification, UnregisterSuspendResumeNotification, HPOWERNOTIFY,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        GetWindowLongPtrW, PostQuitMessage, RegisterClassW, SetWindowLongPtrW, TranslateMessage,
        UnregisterClassW, CREATESTRUCTW, DEVICE_NOTIFY_WINDOW_HANDLE, GWLP_USERDATA, HWND_MESSAGE,
        MSG, WM_CLOSE, WM_DESTROY, WM_NCCREATE, WNDCLASSW,
    };

    use crate::autolock::{WM_POWERBROADCAST, WM_WTSSESSION_CHANGE};

    type EventCallback = Box<dyn Fn(OsSessionEvent) + Send>;

    struct ListenerState {
        callback: EventCallback,
        power_notify: HPOWERNOTIFY,
    }

    static CLASS_SEQ: AtomicU64 = AtomicU64::new(1);

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_NCCREATE => {
                let cs = lparam as *const CREATESTRUCTW;
                if !cs.is_null() {
                    let state_ptr = (*cs).lpCreateParams as isize;
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr);
                }
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_WTSSESSION_CHANGE | WM_POWERBROADCAST => {
                if let Some(event) = OsSessionEvent::from_win32_message(msg, wparam) {
                    if !matches!(event, OsSessionEvent::Other(_)) {
                        let state_ptr =
                            GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const ListenerState;
                        if !state_ptr.is_null() {
                            // Catch unwinds so a panicking callback never crosses the Win32 FFI boundary.
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                ((*state_ptr).callback)(event);
                            }));
                        }
                    }
                }
                if msg == WM_POWERBROADCAST {
                    1
                } else {
                    0
                }
            }
            WM_CLOSE => {
                let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ListenerState;
                if !state_ptr.is_null() && (*state_ptr).power_notify != 0 {
                    let _ = UnregisterSuspendResumeNotification((*state_ptr).power_notify);
                    (*state_ptr).power_notify = 0;
                }
                let _ = DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                let state_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ListenerState;
                if !state_ptr.is_null() && (*state_ptr).power_notify != 0 {
                    let _ = UnregisterSuspendResumeNotification((*state_ptr).power_notify);
                    (*state_ptr).power_notify = 0;
                }
                let _ = WTSUnRegisterSessionNotification(hwnd);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<isize, PlatformError>>(1);
    let seq = CLASS_SEQ.fetch_add(1, Ordering::Relaxed);
    let class_name: Vec<u16> = format!("AQPassSessionListener_{seq}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let boxed_state = Box::new(ListenerState {
        callback: Box::new(on_event),
        power_notify: 0,
    });

    let thread = std::thread::Builder::new()
        .name("aq-pass-os-session-listener".to_owned())
        .spawn(move || {
            let state_raw = Box::into_raw(boxed_state);

            // SAFETY: Win32 message-only window lifecycle stays confined to this thread.
            unsafe {
                let hinstance = GetModuleHandleW(ptr::null());
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinstance,
                    hIcon: ptr::null_mut(),
                    hCursor: ptr::null_mut(),
                    hbrBackground: ptr::null_mut(),
                    lpszMenuName: ptr::null(),
                    lpszClassName: class_name.as_ptr(),
                };

                if RegisterClassW(&wc) == 0 {
                    let _ = Box::from_raw(state_raw);
                    let _ = ready_tx.send(Err(PlatformError::OsListenerFailed(
                        "RegisterClassW failed",
                    )));
                    return;
                }

                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    ptr::null_mut(),
                    hinstance,
                    state_raw.cast(),
                );

                if hwnd.is_null() {
                    let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
                    let _ = Box::from_raw(state_raw);
                    let _ = ready_tx.send(Err(PlatformError::OsListenerFailed(
                        "CreateWindowExW(HWND_MESSAGE) failed",
                    )));
                    return;
                }

                if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) == 0 {
                    let _ = DestroyWindow(hwnd);
                    let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
                    let _ = Box::from_raw(state_raw);
                    let _ = ready_tx.send(Err(PlatformError::OsListenerFailed(
                        "WTSRegisterSessionNotification failed",
                    )));
                    return;
                }

                let power_notify =
                    RegisterSuspendResumeNotification(hwnd as HANDLE, DEVICE_NOTIFY_WINDOW_HANDLE);
                if power_notify == 0 {
                    let _ = WTSUnRegisterSessionNotification(hwnd);
                    let _ = DestroyWindow(hwnd);
                    let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
                    let _ = Box::from_raw(state_raw);
                    let _ = ready_tx.send(Err(PlatformError::OsListenerFailed(
                        "RegisterSuspendResumeNotification failed",
                    )));
                    return;
                }
                (*state_raw).power_notify = power_notify;

                let _ = ready_tx.send(Ok(hwnd as isize));

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                if (*state_raw).power_notify != 0 {
                    let _ = UnregisterSuspendResumeNotification((*state_raw).power_notify);
                    (*state_raw).power_notify = 0;
                }
                let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
                let _ = Box::from_raw(state_raw);
            }
        })
        .map_err(|_| PlatformError::OsListenerFailed("failed to spawn OS session listener thread"))?;

    match ready_rx.recv() {
        Ok(Ok(hwnd)) => Ok(SessionListenerHandle {
            hwnd,
            thread: Some(thread),
        }),
        Ok(Err(err)) => {
            let _ = thread.join();
            Err(err)
        }
        Err(_) => {
            let _ = thread.join();
            Err(PlatformError::OsListenerFailed(
                "OS session listener thread exited before initialization",
            ))
        }
    }
}

/// Non-Windows fallback: returns `Err(PlatformError::OsListenerFailed)`.
#[cfg(not(windows))]
pub fn start_windows_session_listener<F>(
    _on_event: F,
) -> Result<SessionListenerHandle, PlatformError>
where
    F: Fn(OsSessionEvent) + Send + 'static,
{
    Err(PlatformError::OsListenerFailed(
        "Windows session listener is only supported on Windows",
    ))
}

/// Returns the OS-wide user inactivity duration in seconds using `GetLastInputInfo` + `GetTickCount`.
///
/// Uses wrapping subtraction on `u32` tick counts so 49.7-day uptime rollovers are handled safely.
#[cfg(windows)]
pub fn get_os_idle_seconds() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::GetTickCount;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

    let mut lii = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };

    // SAFETY: `lii.cbSize` is initialized to the exact size of `LASTINPUTINFO`.
    let ok = unsafe { GetLastInputInfo(&mut lii) };
    if ok == 0 {
        return None;
    }

    // SAFETY: `GetTickCount` has no preconditions.
    let now_ms = unsafe { GetTickCount() };
    let elapsed_ms = now_ms.wrapping_sub(lii.dwTime);
    Some(u64::from(elapsed_ms / 1000))
}

/// Non-Windows fallback for OS idle detection.
#[cfg(not(windows))]
pub fn get_os_idle_seconds() -> Option<u64> {
    None
}
