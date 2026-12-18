// Copyright (c) 2023 Contributors to the Eclipse Foundation
//
// See the NOTICE file(s) distributed with this work for additional
// information regarding copyright ownership.
//
// This program and the accompanying materials are made available under the
// terms of the Apache Software License 2.0 which is available at
// https://www.apache.org/licenses/LICENSE-2.0, or the MIT license
// which is available at https://opensource.org/licenses/MIT.
//
// SPDX-License-Identifier: Apache-2.0 OR MIT

#![allow(non_camel_case_types)]
#![allow(clippy::missing_safety_doc)]
#![allow(unused_variables)]

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, FALSE,
};
use windows_sys::Win32::Storage::FileSystem::DeleteFileA;

use crate::posix::types::*;

use crate::win32call;

use super::win32_handle_translator::HandleTranslator;

pub unsafe fn remove(pathname: *const c_char) -> int {
    // Like stat(), resolve emulated sockets first. They have no file whose
    // ACL can be changed, so chmod would report ERROR_FILE_NOT_FOUND.
    if HandleTranslator::get_instance().remove_uds(pathname) {
        return 0;
    }

    // The owner already has DELETE rights, even for read-only POSIX modes.
    // Remove directly: optional resources can have no parent directory,
    // and a failed delete must not change the ACL of an existing object.

    let (has_deleted, _) = unsafe {
        win32call! { DeleteFileA(pathname as *const u8), ignore ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_ACCESS_DENIED }
    };
    if has_deleted == FALSE {
        return -1;
    }

    0
}

#[cfg(test)]
mod tests {
    use super::remove;
    use crate::posix::{Errno, chmod};
    use alloc::ffi::CString;

    #[test]
    fn remove_distinguishes_missing_paths_from_access_denied() {
        let name = format!("iox2_remove_test_{}", std::process::id());
        let dir = CString::new(name.as_str()).unwrap();
        let file = CString::new(format!("{name}/payload.type_definition")).unwrap();
        // SAFETY: Both buffers are live, NUL-terminated paths throughout the test.
        unsafe {
            assert_eq!(remove(file.as_ptr().cast()), -1);
            assert_eq!(Errno::get(), Errno::ENOENT);
            std::fs::create_dir(&name).unwrap();
            assert_eq!(remove(dir.as_ptr().cast()), -1);
            assert_eq!(Errno::get(), Errno::EACCES);
            std::fs::write(file.to_str().unwrap(), b"test").unwrap();
            assert_eq!(chmod(file.as_ptr().cast(), 0o400), 0);
            assert_eq!(remove(file.as_ptr().cast()), 0);
            assert_eq!(remove(file.as_ptr().cast()), -1);
            assert_eq!(Errno::get(), Errno::ENOENT);
            std::fs::remove_dir(&name).unwrap();
        }
    }
}
