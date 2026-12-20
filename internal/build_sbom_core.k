namespace build_sbom_core;

import std;

fn total_components(direct: i64, transitive: i64) -> i64 {
    return 1 + direct + transitive;
}
