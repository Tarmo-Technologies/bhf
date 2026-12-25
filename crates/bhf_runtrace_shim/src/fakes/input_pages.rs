// SPDX-License-Identifier: Apache-2.0

//! Memory that shows the current input, as if a peer of the target had written
//! it there.
//!
//! No hook runs when the target reads such memory, and it may keep a pointer
//! into it for the whole run: what it reads has to change with the input, in
//! place. But the target may also keep data of its own there, which has to
//! stay. The kernel tells the two apart. The memory is a private mapping of a
//! file that the shim writes each input to: a page the target has only read
//! shows what the file holds now, and one it has written is its own copy.

/// How much of a mapping shows the input. The rest is zero.
const SHOWN_BYTES: usize = 64 * 1024;

/// Where the mappings get what they show: one file for all of them, so that an
/// input is written once however many there are.
pub struct InputPages {
    file: Option<InputFile>,
}

struct InputFile {
    fd: libc::c_int,
    /// Its device and inode. A target that closes every descriptor may get
    /// this one's number for a file of its own.
    identity: (libc::dev_t, libc::ino_t),
    view: InputView,
}

/// The shim's own mapping of the file, which lasts as long as the process.
#[derive(Clone, Copy)]
pub struct InputView {
    start: usize,
    /// As much as the largest mapping shows.
    len: usize,
}

impl InputPages {
    pub const NONE: Self = Self { file: None };

    /// Map `size` bytes and return where. They show the input once
    /// [`InputView::show_input`] has run on [`view`](Self::view).
    pub fn map(&mut self, size: usize) -> Option<usize> {
        let file = self.open_file()?;
        let shown = size.min(SHOWN_BYTES);
        let private = libc::MAP_PRIVATE;
        let memory = map_pages(0, size, private | libc::MAP_ANONYMOUS, -1)?;
        if map_pages(memory, shown, private | libc::MAP_FIXED, file.fd).is_none() {
            unmap(memory, size);
            return None;
        }
        file.view.len = file.view.len.max(shown);
        Some(memory)
    }

    pub fn view(&self) -> Option<InputView> {
        self.file.as_ref().map(|file| file.view)
    }

    /// The file, made anew when the target closed it. What it mapped before
    /// then stays as it is.
    fn open_file(&mut self) -> Option<&mut InputFile> {
        let file = self.file.take();
        self.file = file
            .filter(|file| identity(file.fd) == Some(file.identity))
            .or_else(InputFile::create);
        self.file.as_mut()
    }
}

impl InputFile {
    fn create() -> Option<Self> {
        let name = c"bhf_input_pages".as_ptr();
        // SAFETY: a plain system call with a NUL-terminated name.
        let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name, libc::MFD_CLOEXEC) };
        let fd = libc::c_int::try_from(fd).ok().filter(|fd| *fd >= 0)?;
        // SAFETY: `fd` is this function's own.
        let sized = unsafe { libc::ftruncate(fd, SHOWN_BYTES as libc::off_t) } == 0;
        let start = sized.then(|| map_pages(0, SHOWN_BYTES, libc::MAP_SHARED, fd));
        if let (Some(start), Some(identity)) = (start.flatten(), identity(fd)) {
            let view = InputView { start, len: 0 };
            return Some(Self { fd, identity, view });
        }
        // SAFETY: as above.
        unsafe { libc::close(fd) };
        None
    }
}

impl InputView {
    /// Write what `resource` holds for the current input to the file.
    pub fn show_input(self, resource: &[u8]) {
        // SAFETY: the view is `SHOWN_BYTES >= len` writable bytes that stay
        // mapped, and no other reference to them exists.
        let view = unsafe { std::slice::from_raw_parts_mut(self.start as *mut u8, self.len) };
        crate::tsan::unseen(|| {
            let filled = crate::fakes::data::fill_bytes(resource, view);
            view[filled..].fill(0);
        });
    }
}

fn identity(fd: libc::c_int) -> Option<(libc::dev_t, libc::ino_t)> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `stat` is a writable `struct stat`, filled when fstat succeeds.
    unsafe {
        (libc::fstat(fd, stat.as_mut_ptr()) == 0).then(|| {
            let stat = stat.assume_init();
            (stat.st_dev, stat.st_ino)
        })
    }
}

/// Map `size` readable and writable bytes, at `address` unless that is 0.
fn map_pages(address: usize, size: usize, flags: libc::c_int, fd: libc::c_int) -> Option<usize> {
    let access = libc::PROT_READ | libc::PROT_WRITE;
    // SAFETY: a mapping of its own, or over pages the caller has just mapped.
    let memory = unsafe { libc::mmap(address as *mut libc::c_void, size, access, flags, fd, 0) };
    (memory != libc::MAP_FAILED).then_some(memory as usize)
}

/// Give back what [`InputPages::map`] returned for `size`. Nothing may use it
/// any more.
pub fn unmap(memory: usize, size: usize) {
    // SAFETY: the caller owns the mapping.
    unsafe { libc::munmap(memory as *mut libc::c_void, size) };
}
