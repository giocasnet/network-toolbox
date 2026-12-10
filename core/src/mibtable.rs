//! Tables returned by the IP Helper `Get*Table2` functions (`GetIpNetTable2`,
//! `GetIpForwardTable2`, `GetIpInterfaceTable`, `GetUnicastIpAddressTable`).
//!
//! Windows allocates the table and hands back a pointer through an out parameter;
//! it must be released with `FreeMibTable`. [`MibTable`] owns that pointer:
//! - it exists only if the call succeeded **and** the pointer is not null,
//! - [`MibTable::rows`] gives a slice that borrows the table, so the rows cannot
//!   outlive it,
//! - `Drop` calls `FreeMibTable`, on every path (early returns included).
//!
//! The rows are read from the pointer returned by Windows (not from a reference
//! to the header), because the `Table` field is declared as a one-element array
//! while the allocation holds `NumEntries` rows.

use std::ffi::c_void;
use std::ptr::{addr_of, NonNull};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    MIB_IPINTERFACE_TABLE, MIB_IPNET_ROW2, MIB_IPNET_TABLE2, MIB_UNICASTIPADDRESS_ROW,
    MIB_UNICASTIPADDRESS_TABLE,
};

/// Header of an IP Helper table: `NumEntries` followed by the rows.
///
/// # Safety
/// `len` must return the header's `NumEntries` and `first` the address of its
/// `Table` field, computed without creating a reference to the header.
pub(crate) unsafe trait MibHeader {
    type Row;
    fn len(&self) -> usize;
    /// # Safety
    /// `p` must point to a live table allocated by Windows.
    unsafe fn first(p: *const Self) -> *const Self::Row;
}

macro_rules! mib_header {
    ($($table:ty => $row:ty),* $(,)?) => {$(
        unsafe impl MibHeader for $table {
            type Row = $row;
            fn len(&self) -> usize {
                self.NumEntries as usize
            }
            unsafe fn first(p: *const Self) -> *const $row {
                // SAFETY: `p` is valid (caller); `addr_of!` takes the field's
                // address without reading it or creating a reference.
                unsafe { addr_of!((*p).Table) as *const $row }
            }
        }
    )*};
}

mib_header! {
    MIB_IPNET_TABLE2 => MIB_IPNET_ROW2,
    MIB_IPFORWARD_TABLE2 => MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_TABLE => MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_TABLE => MIB_UNICASTIPADDRESS_ROW,
}

/// Table allocated by Windows, freed with `FreeMibTable` when dropped.
pub(crate) struct MibTable<T: MibHeader>(NonNull<T>);

impl<T: MibHeader> MibTable<T> {
    /// Calls `get` (e.g. `|p| unsafe { GetIpNetTable2(AF_UNSPEC, p) }`) and takes
    /// ownership of the table. `None` if the call fails or leaves the pointer null.
    pub(crate) fn fetch(get: impl FnOnce(*mut *mut T) -> u32) -> Option<Self> {
        let mut p: *mut T = std::ptr::null_mut();
        let status = get(&mut p);
        if p.is_null() {
            return None;
        }
        let table = Self(NonNull::new(p)?);
        // a failed call should not allocate; if it did, `table` frees it here
        (status == 0).then_some(table)
    }

    /// The rows of the table (empty if `NumEntries` is 0).
    pub(crate) fn rows(&self) -> &[T::Row] {
        // SAFETY: the pointer is non-null and the table stays allocated while
        // `self` lives; the header is initialised by Windows.
        let n = unsafe { self.0.as_ref() }.len();
        if n == 0 {
            return &[];
        }
        // SAFETY: Windows allocates `NumEntries` contiguous, initialised rows
        // starting at `Table`; the slice borrows `self`, so it ends before
        // `FreeMibTable`.
        unsafe { std::slice::from_raw_parts(T::first(self.0.as_ptr()), n) }
    }
}

impl<T: MibHeader> Drop for MibTable<T> {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a `Get*Table2` call and is freed only here.
        unsafe { FreeMibTable(self.0.as_ptr() as *const c_void) };
    }
}
