//! AppContainer profiles for ephemeral sandboxes and stable identities.
//!
//! A profile is what turns a process token into an AppContainer token. Its
//! package SID keys persistent grants and the firewall's loopback exemption;
//! named sandboxes use a separate capability SID for ordinary grants.
//! Ephemeral profiles are removed with their sandbox; named profiles remain
//! registered until their identity is removed. The SID is copied out of the
//! creation call's allocation, so the profile is a `Send`/`Sync` value.

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_DIRECTORY_FILE, FILE_OPEN_IF, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, HANDLE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, UNICODE_STRING,
};
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
    DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
};
use windows::Win32::Storage::FileSystem::{
    DDD_EXACT_MATCH_ON_REMOVE, DDD_NO_BROADCAST_SYSTEM, DDD_REMOVE_DEFINITION, DefineDosDeviceW,
    FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    SYNCHRONIZE,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::{HRESULT, HSTRING, PCWSTR, PWSTR};

use super::machine_lock;
use super::sid::Sid;
use super::{Win32Failure, wide};

/// The AppContainer profile a sandbox's processes run in.
///
/// Ephemeral sandboxes receive a random profile; an explicit identity reuses
/// its named profile and its persistent package SID.
#[derive(Debug)]
pub(crate) struct Profile {
    /// Drop the per-sandbox alias before removing the underlying profile.
    paths: PrivatePaths,
    /// Owns the system registration and deletes it when this profile is dropped.
    _registration: Option<Registration>,
    /// The package SID used by the token and persistent grants.
    sid: Sid,
    /// The real package directory used for persistent records and volume grants.
    folder: PathBuf,
}

impl Profile {
    /// Create the profile for a new sandbox, under `name`.
    ///
    /// Any failure — including an already-existing profile, which a random
    /// name makes a bug rather than a case — is reported with the call or
    /// path operation that failed.
    pub(crate) fn create(name: &str) -> Result<Self, Win32Failure> {
        let name_wide = wide(name);
        let display = wide("heel sandbox");
        let description = wide("heel sandbox");

        // SAFETY: every string is NUL-terminated and outlives the call. The
        // returned PSID is allocated for the caller under a `FreeSid`
        // contract; `Sid::from_owned_psid` copies it and releases it.
        let sid = unsafe {
            CreateAppContainerProfile(
                PCWSTR(name_wide.as_ptr()),
                PCWSTR(display.as_ptr()),
                PCWSTR(description.as_ptr()),
                None,
            )
        }
        .map_err(Win32Failure::call("CreateAppContainerProfile"))?;

        let registration = Registration {
            name: name.to_owned(),
        };
        Self::from_owned_psid(name, sid, Some(registration))
    }

    /// Open the persistent profile named `name`, creating it when absent.
    ///
    /// Concurrent opens of one name race: a colliding first-time create fails
    /// one caller outright, and an opener told the profile already exists can
    /// reach `from_sid` before its creator made the profile folder. The whole
    /// open — the create call, the ALREADY_EXISTS derive, folder resolution
    /// and `Temp` creation — runs under a machine-wide mutex named for the
    /// profile, so a concurrent opener waits and then sees the finished
    /// profile. `Identity::named` bars every character a kernel object name
    /// forbids, so the profile name is safe inside the mutex name.
    pub(crate) fn open_named(name: &str) -> Result<Self, Win32Failure> {
        let mutex = format!("Global\\heel-profile-{name}");
        let _guard = machine_lock::lock(&mutex)
            .map_err(Win32Failure::io("lock the AppContainer profile"))?;
        let name_wide = wide(name);
        let display = wide("heel sandbox");
        let description = wide("heel sandbox");
        // SAFETY: every string is NUL-terminated and outlives the call.
        let sid = unsafe {
            CreateAppContainerProfile(
                PCWSTR(name_wide.as_ptr()),
                PCWSTR(display.as_ptr()),
                PCWSTR(description.as_ptr()),
                None,
            )
        };
        let sid = match sid {
            Ok(sid) => sid,
            Err(error) if error.code() == HRESULT::from_win32(ERROR_ALREADY_EXISTS.0) => {
                return Self::from_sid(name, Self::derive_sid(name)?, None);
            }
            Err(source) => {
                return Err(Win32Failure::Win32 {
                    call: "CreateAppContainerProfile",
                    source,
                });
            }
        };
        Self::from_owned_psid(name, sid, None)
    }

    /// Delete the persistent profile named `name`.
    pub(crate) fn delete_named(name: &str) -> Result<(), Win32Failure> {
        let name_wide = wide(name);
        // SAFETY: `name_wide` is NUL-terminated and outlives the call.
        unsafe { DeleteAppContainerProfile(PCWSTR(name_wide.as_ptr())) }
            .map_err(Win32Failure::call("DeleteAppContainerProfile"))
    }

    /// Derive the package SID for a profile name whether or not it exists.
    pub(crate) fn derive_sid(name: &str) -> Result<Sid, Win32Failure> {
        let name = wide(name);
        // SAFETY: `name` is NUL-terminated and outlives the call; the returned
        // PSID uses the `FreeSid` allocation contract.
        let sid = unsafe { DeriveAppContainerSidFromAppContainerName(PCWSTR(name.as_ptr())) }
            .map_err(Win32Failure::call(
                "DeriveAppContainerSidFromAppContainerName",
            ))?;
        Sid::from_owned_psid(sid)
    }

    fn from_owned_psid(
        name: &str,
        psid: windows::Win32::Security::PSID,
        registration: Option<Registration>,
    ) -> Result<Self, Win32Failure> {
        let sid = Sid::from_owned_psid(psid)?;
        Self::from_sid(name, sid, registration)
    }

    fn from_sid(
        name: &str,
        sid: Sid,
        registration: Option<Registration>,
    ) -> Result<Self, Win32Failure> {
        let folder = Self::folder_for_sid(&sid)?;
        let paths = PrivatePaths::new(&folder, name)?;
        tracing::debug!(
            profile = %name,
            sid = %sid.as_string(),
            folder = %folder.display(),
            "created AppContainer profile"
        );
        Ok(Self {
            _registration: registration,
            sid,
            folder,
            paths,
        })
    }

    /// Resolve the folder Windows associates with `sid`.
    pub(crate) fn folder_for_sid(sid: &Sid) -> Result<PathBuf, Win32Failure> {
        let sid_wide = wide(sid.as_string());
        // SAFETY: `sid_wide` is NUL-terminated and the SID remains alive
        // through the call.
        let folder = unsafe { GetAppContainerFolderPath(PCWSTR(sid_wide.as_ptr())) }
            .map_err(Win32Failure::call("GetAppContainerFolderPath"))?;
        Ok(TaskWide(folder).path())
    }

    /// The package SID used by the token and persistent grants.
    pub(crate) fn sid(&self) -> &Sid {
        &self.sid
    }

    /// The folder `GetAppContainerFolderPath` reports for this package SID.
    pub(crate) fn folder(&self) -> &Path {
        &self.folder
    }

    pub(super) fn paths(&self) -> (&Path, &Path) {
        (&self.paths.base, &self.paths.temp)
    }
}

/// AppContainer startup derives TEMP and TMP by appending the entire package
/// suffix to LOCALAPPDATA. Short and long name lookups enumerate its parents,
/// so place that suffix *inside* the profile. A logon-local DOS device starts
/// lookups there, without exposing any host directory or occupying a drive.
#[derive(Debug)]
struct PrivatePaths {
    device: HSTRING,
    target: HSTRING,
    base: PathBuf,
    temp: PathBuf,
}

impl PrivatePaths {
    fn new(folder: &Path, name: &str) -> Result<Self, Win32Failure> {
        let base = local_app_data(folder, name)?;
        let relative = folder
            .strip_prefix(base)
            .map_err(|_| unexpected_folder(folder, name))?
            .join("Temp");
        let mut parent = super::acl::profile_root(folder)
            .map_err(Win32Failure::grant_at("open profile", folder))?;
        for component in relative.iter() {
            parent = subdirectory(&parent, component)?;
        }
        // A named profile may have several independent live sandboxes.
        let id = format!("heel-{:032x}", rand::random::<u128>());
        // Use the local device namespace. The verbatim prefix prevents
        // cmd.exe from executing a batch file through its TEMP path.
        let base = PathBuf::from(format!(r"\\.\{id}"));
        let temp = base.join(relative);
        let device = HSTRING::from(id.as_str());
        let target = HSTRING::from(folder);
        // SAFETY: both strings are NUL-terminated and live through the call.
        unsafe { DefineDosDeviceW(DDD_NO_BROADCAST_SYSTEM, &device, &target) }
            .map_err(Win32Failure::call("DefineDosDeviceW"))?;
        Ok(Self {
            device,
            target,
            base,
            temp,
        })
    }
}

impl Drop for PrivatePaths {
    fn drop(&mut self) {
        // SAFETY: these are exactly the strings retained at creation. Remove
        // only this definition even if another mapping was added later.
        if let Err(error) = unsafe {
            DefineDosDeviceW(
                DDD_NO_BROADCAST_SYSTEM | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE,
                &self.device,
                &self.target,
            )
        } {
            tracing::warn!(path=%self.base.display(),%error,"failed to remove profile alias");
        }
    }
}

/// A named profile is writable by its other instances. Never create a
/// directory by following an existing junction out of that profile.
fn subdirectory(
    parent: &OwnedHandle,
    component: &std::ffi::OsStr,
) -> Result<OwnedHandle, Win32Failure> {
    let mut text = component.encode_wide().collect::<Vec<_>>();
    let length = u16::try_from(std::mem::size_of_val(text.as_slice()))
        .map_err(|_| Win32Failure::Invalid("profile component exceeds UNICODE_STRING".into()))?;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: PWSTR(text.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<OBJECT_ATTRIBUTES>())
            .expect("fixed-size object attributes"),
        RootDirectory: HANDLE(parent.as_raw_handle()),
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..Default::default()
    };
    let mut handle = HANDLE::default();
    // SAFETY: the name is one counted component. The parent, buffer and
    // output pointers are live through this synchronous directory open.
    unsafe {
        NtCreateFile(
            &mut handle,
            FILE_TRAVERSE | SYNCHRONIZE,
            &attributes,
            &mut IO_STATUS_BLOCK::default(),
            None,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
    }
    .ok()
    .map_err(Win32Failure::call("NtCreateFile (private directory)"))?;
    // SAFETY: NtCreateFile returned a new owned handle on success.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}

/// Owns an AppContainer registration and deletes it when dropped.
#[derive(Debug)]
struct Registration {
    name: String,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.delete();
    }
}

impl Registration {
    fn delete(&self) {
        let name = wide(&self.name);
        // SAFETY: `name` is NUL-terminated and outlives the call.
        if let Err(error) = unsafe { DeleteAppContainerProfile(PCWSTR(name.as_ptr())) } {
            tracing::warn!(profile = %self.name, %error, "failed to delete AppContainer profile");
        }
    }
}

/// Strip and validate the profile suffix Windows appends to child `LOCALAPPDATA`.
fn local_app_data(folder: &Path, profile_name: &str) -> Result<PathBuf, Win32Failure> {
    let Some(profile_folder) = folder.parent() else {
        return Err(unexpected_folder(folder, profile_name));
    };
    let Some(packages_folder) = profile_folder.parent() else {
        return Err(unexpected_folder(folder, profile_name));
    };
    let Some(base) = packages_folder.parent() else {
        return Err(unexpected_folder(folder, profile_name));
    };
    let valid_suffix = component_is(folder, "AC")
        && component_is(profile_folder, profile_name)
        && component_is(packages_folder, "Packages");
    if !valid_suffix {
        return Err(unexpected_folder(folder, profile_name));
    }
    Ok(base.to_path_buf())
}

/// Whether the final path component matches `expected`, ignoring case.
fn component_is(path: &Path, expected: &str) -> bool {
    path.file_name()
        .is_some_and(|component| component.to_string_lossy().eq_ignore_ascii_case(expected))
}

/// Report a profile folder whose suffix does not match the expected layout.
fn unexpected_folder(folder: &Path, profile_name: &str) -> Win32Failure {
    Win32Failure::Invalid(format!(
        "GetAppContainerFolderPath returned unexpected folder {} for profile {profile_name}",
        folder.display()
    ))
}

/// The system folder checked by the shell for CommonApplicationData.
/// The child's environment cannot choose the directory to be granted.
pub(super) fn program_data() -> Result<PathBuf, Win32Failure> {
    // SAFETY: the folder identifier is valid for the call. A null token
    // queries the current user. The shell returns a task-allocated string.
    let path = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, KF_FLAG_DEFAULT, None) }
        .map_err(Win32Failure::call(
            "SHGetKnownFolderPath(FOLDERID_ProgramData)",
        ))?;
    Ok(TaskWide(path).path())
}

/// A task-allocated folder path returned by the shell or the profile API.
struct TaskWide(PWSTR);

impl TaskWide {
    fn path(&self) -> PathBuf {
        // SAFETY: both folder APIs return a NUL-terminated string that
        // remains allocated until this owner is dropped.
        PathBuf::from(OsString::from_wide(unsafe { self.0.as_wide() }))
    }
}

impl Drop for TaskWide {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: both folder APIs allocate this string for
            // the caller with the `CoTaskMemFree` deallocation contract.
            unsafe { CoTaskMemFree(Some(self.0.0.cast())) };
        }
    }
}
