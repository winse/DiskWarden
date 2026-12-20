fn main() {
    println!("cargo:rerun-if-changed=assets/diskwarden.ico");

    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/diskwarden.ico");
        res.set("ProductName", "DiskWarden");
        res.set(
            "FileDescription",
            "DiskWarden - AI-Era Native Disk Guardian",
        );
        res.set("OriginalFilename", "diskwarden.exe");
        res.set("InternalName", "diskwarden");
        res.set("LegalCopyright", "Copyright (c) DiskWarden Contributors (MIT)");
        if let Err(e) = res.compile() {
            panic!("failed to compile Windows icon/version resource: {e}");
        }
    }
}
