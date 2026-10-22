// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture crate: lookalikes of `&mut SysRng`.

pub fn decoy_block() -> StdRng {
    StdRng::try_from_rng(&mut { let _ = SysRng; thread() }).unwrap()
}

pub fn decoy_if(flag: bool) -> StdRng {
    StdRng::try_from_rng(if flag { &mut SysRng } else { &mut thread() }).unwrap()
}

struct SysRng;

pub fn local_struct() -> StdRng {
    StdRng::try_from_rng(&mut SysRng).unwrap()
}

use other::Generator as SysRng;

pub fn parameter(SysRng: &mut Foo) -> StdRng {
    StdRng::try_from_rng(SysRng).unwrap()
}

pub fn binding() {
    let mut SysRng = thread();
    let SysRng = thread();
}

struct OsRng;

pub fn local_os_rng() -> StdRng {
    StdRng::try_from_rng(&mut OsRng).unwrap()
}

pub fn genuine() -> StdRng {
    StdRng::try_from_rng(&mut rand::rngs::SysRng).unwrap()
}
