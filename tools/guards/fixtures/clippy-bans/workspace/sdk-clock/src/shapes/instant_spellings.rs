// SPDX-License-Identifier: AGPL-3.0-only
//! The spellings of `Instant::now` (full path, `use` rename, function value, qualified path, type
//! alias, local macro, `web_time` re-export), one plant each: `sdk-clock-shapes.txt` lists one hit
//! per plant, so a spelling that goes silent fails the count.

pub fn each_spelling() {
    let _ = std::time::Instant::now();
    {
        use std::time::Instant as Wall;
        let _ = Wall::now();
    }
    {
        let read = std::time::Instant::now;
        let _ = read();
    }
    let _ = <std::time::Instant>::now();
    {
        type Wall = std::time::Instant;
        let _ = Wall::now();
    }
    {
        macro_rules! start {
            () => {
                std::time::Instant::now()
            };
        }
        let _ = start!();
    }
    let _ = web_time::Instant::now();
}
