// Build identity for /healthz "build" (src/sphere_build.rs, vendored by clients:sync in auth-spherein-space).
include!("src/sphere_build.rs");

fn main() {
    sphere_build_emit();
}
