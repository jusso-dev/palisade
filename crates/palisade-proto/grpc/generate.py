"""Regenerate the checked-in tonic bindings with cargo and protoc on PATH."""
from pathlib import Path
import subprocess
import tempfile

schema = Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(prefix="palisade-grpc-") as work:
    project = Path(work)
    (project / "src").mkdir()
    (project / "Cargo.toml").write_text("""[package]
name = "palisade-grpc-generator"
version = "0.0.0"
edition = "2024"
[dependencies]
tonic-prost-build = "=0.14.6"
""")
    (project / "src/main.rs").write_text("""fn main() {
    let dir = std::path::PathBuf::from(std::env::args_os().nth(1).unwrap());
    tonic_prost_build::configure().build_transport(false).emit_rerun_if_changed(false).out_dir(&dir)
        .compile_protos(&[dir.join("agent.proto")], &[dir.clone()]).unwrap();
}
""")
    subprocess.run(["cargo", "run", "--quiet", "--", str(schema)], cwd=project, check=True)
