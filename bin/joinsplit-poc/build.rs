fn main() {
    // zcashlabs/lightwallet-protocol #6 at b16362bf49d7ff0c913be866a82a0392d96fc374.
    tonic_prost_build::configure()
        .generate_default_stubs(true)
        .compile_protos(&["schema/service.proto"], &["schema"])
        .unwrap();
}
