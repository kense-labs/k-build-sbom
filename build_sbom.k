namespace build_sbom;

import std;
import .internal.build_sbom_core;

struct SbomInventory {
    ok:               bool     = false,
    rc:               i64      = 0,
    total_components: i64      = 0,
    spdx_header:      u8[..63] = "",
}

inline fn sbom_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; }
    if rc == 1 { return "invalid_sbom_counts_or_root"; }
    if rc == 2 { return "unpinned_component_version"; }
    return "unknown_error";
}

inline fn emit_inventory(root_pkg: const u8[:], direct: i64, transitive: i64, unpinned_count: i64) -> SbomInventory {
    if root_pkg.len == 0 || root_pkg.len > 32 || direct < 0 || transitive < 0 || unpinned_count < 0 {
        return SbomInventory { ok: false, rc: 1, .. };
    }
    if unpinned_count > 0 {
        return SbomInventory { ok: false, rc: 2, .. };
    }
    var buf: u8[>..] = [];
    buf.append("SPDX-2.3:");
    buf.append(root_pkg);
    var out = SbomInventory {
        ok:               true,
        rc:               0,
        total_components: build_sbom_core::total_components(direct, transitive),
        ..
    };
    out.spdx_header = buf[..];
    return out;
}
