import std;
import build_sbom from "..";

fn main() {
    let s = build_sbom::emit_inventory("kense_app", 3, 5, 0);
    assert(s.ok && s.total_components == 9 && s.spdx_header[..] == "SPDX-2.3:kense_app");

    let e = build_sbom::emit_inventory("kense_app", 3, 5, 1);
    assert(!e.ok && e.rc == 2);
    assert(build_sbom::sbom_diagnostic(e.rc) == "unpinned_component_version");
    print("E2E OK");
}
