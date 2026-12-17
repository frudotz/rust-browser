fn main() -> std::process::ExitCode {
    std::process::ExitCode::from(orbit_browser::run().clamp(0, 255) as u8)
}
