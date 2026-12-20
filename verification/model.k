import std;
import build_sbom from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}

fn main() {
    var idx: i64 = 0;
    for ri in 0..2 {
        for dir in 0..3 {
            for tr in 0..2 {
                for unp in 0..3 {
                    let root = if ri == 1 { "pkg" } else { "" };
                    let exp = ri == 1 && unp == 0;
                    let r = build_sbom::emit_inventory(root, dir, tr, unp);
                    let post = if exp {
                        r.rc == 0 && r.total_components == 1 + dir + tr && r.spdx_header[..] == "SPDX-2.3:pkg"
                    } else {
                        r.rc > 0 && r.total_components == 0
                    };
                    law(idx, exp, r.ok, post);
                    idx += 1;
                }
            }
        }
    }
}
