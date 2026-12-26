use std::path::PathBuf;
use std::process::Command;

fn system32() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32")
}

#[must_use]
pub fn system_command(name: &str) -> Command {
    Command::new(system32().join(format!("{name}.exe")))
}

#[must_use]
pub fn powershell(script: &str) -> Command {
    let mut command = Command::new(
        system32()
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe"),
    );
    let script = format!("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {script}");
    command.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &script]);
    command
}

#[cfg(windows)]
mod win32 {
    use std::sync::OnceLock;

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobobjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct JobobjectExtendedLimitInformation {
        basic_limit_information: JobobjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn CreateJobObjectW(lpJobAttributes: *mut std::ffi::c_void, lpName: *const u16) -> *mut std::ffi::c_void;
        fn SetInformationJobObject(
            hJob: *mut std::ffi::c_void,
            JobObjectInformationClass: i32,
            lpJobObjectInformation: *mut std::ffi::c_void,
            cbJobObjectInformationLength: u32,
        ) -> i32;
        fn AssignProcessToJobObject(hJob: *mut std::ffi::c_void, hProcess: *mut std::ffi::c_void) -> i32;
        fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> *mut std::ffi::c_void;
        fn WaitForSingleObject(hHandle: *mut std::ffi::c_void, dwMilliseconds: u32) -> u32;
        fn CloseHandle(hObject: *mut std::ffi::c_void) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process: *mut std::ffi::c_void,
            access: u32,
            token: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn GetTokenInformation(
            token: *mut std::ffi::c_void,
            class: i32,
            info: *mut std::ffi::c_void,
            size: u32,
            returned: *mut u32,
        ) -> i32;
    }

    pub fn is_elevated() -> Result<bool, String> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_ELEVATION_CLASS: i32 = 20;
        // TOKEN_ELEVATION состоит из одного DWORD TokenIsElevated.
        const SIZE: u32 = std::mem::size_of::<u32>() as u32;
        let mut token = std::ptr::null_mut();
        let mut elevated = 0u32;
        let mut returned = 0;
        // OpenProcessToken при успехе передаёт нам новый дескриптор; буфер
        // GetTokenInformation и его размер соответствуют TOKEN_ELEVATION.
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                let error = std::io::Error::last_os_error();
                return Err(format!("Не удалось проверить права Windows (OpenProcessToken): {error}"));
            }
            let token = OwnedHandle::from_raw_handle(token);
            if GetTokenInformation(
                token.as_raw_handle(),
                TOKEN_ELEVATION_CLASS,
                std::ptr::addr_of_mut!(elevated).cast(),
                SIZE,
                &mut returned,
            ) == 0
            {
                let error = std::io::Error::last_os_error();
                return Err(format!("Не удалось проверить права Windows (GetTokenInformation): {error}"));
            }
        }
        if returned != SIZE {
            return Err(format!("Неверный размер TOKEN_ELEVATION: {returned} вместо {SIZE}"));
        }
        Ok(elevated != 0)
    }

    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;

    #[must_use]
    pub fn is_process_running(pid: u32) -> bool {
        unsafe {
            let handle = OpenProcess(SYNCHRONIZE, 0, pid);
            if handle.is_null() {
                return false;
            }
            let res = WaitForSingleObject(handle, 0);
            CloseHandle(handle);
            res == WAIT_TIMEOUT
        }
    }

    struct JobHandle(*mut std::ffi::c_void);
    unsafe impl Send for JobHandle {}
    unsafe impl Sync for JobHandle {}

    fn get_killer_job() -> Option<*mut std::ffi::c_void> {
        static JOB: OnceLock<Option<JobHandle>> = OnceLock::new();
        JOB.get_or_init(|| {
            unsafe {
                let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
                if job.is_null() {
                    return None;
                }
                let mut info = std::mem::zeroed::<JobobjectExtendedLimitInformation>();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    &mut info as *mut _ as *mut std::ffi::c_void,
                    std::mem::size_of::<JobobjectExtendedLimitInformation>() as u32,
                );
                if ok == 0 {
                    CloseHandle(job);
                    return None;
                }
                Some(JobHandle(job))
            }
        })
        .as_ref()
        .map(|j| j.0)
    }

    pub fn assign_process_to_job(pid: u32) -> bool {
        let Some(job) = get_killer_job() else {
            return false;
        };
        unsafe {
            let process = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if process.is_null() {
                return false;
            }
            let res = AssignProcessToJobObject(job, process);
            CloseHandle(process);
            res != 0
        }
    }
}

#[cfg(windows)]
pub use win32::{assign_process_to_job, is_elevated, is_process_running};

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    #[test]
    fn current_process_is_reported_running() {
        let pid = std::process::id();
        assert!(super::is_process_running(pid));
        assert!(!super::is_process_running(999_999_999));
    }
}
