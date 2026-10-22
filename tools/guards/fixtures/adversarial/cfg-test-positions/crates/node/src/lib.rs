// SPDX-License-Identifier: AGPL-3.0-only
//! Each `rand::random()` below is normal code after a `#[cfg(test)]` that
//! annotates something smaller than the item.

pub fn type_parameter<#[cfg(test)] T>() -> u64 {
    rand::random()
}

pub fn lifetime_parameter<'a, #[cfg(test)] 'b>(_value: &'a u8) -> u64 {
    rand::random()
}

pub fn const_parameter<#[cfg(test)] const N: usize>() -> u64 {
    rand::random()
}

pub fn inline_const_block() -> u64 {
    #[cfg(test)]
    const {}
    let value: u64 = rand::random();
    value
}

pub fn closure_parameter() -> u64 {
    let draw = |#[cfg(test)] _unused: u8| rand::random::<u64>();
    draw()
}

pub fn match_arm_block(flag: bool) -> u64 {
    match flag {
        #[cfg(test)]
        true => {}
        _ => rand::random(),
    }
}

pub enum Variant {
    #[cfg(test)]
    Test { value: u8 },
    Normal([u8; 8]),
}

pub fn after_variant() -> u64 {
    rand::random()
}
