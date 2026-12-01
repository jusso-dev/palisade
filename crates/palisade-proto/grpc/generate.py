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
prost = "=0.14.4"
prost-types = "=0.14.4"
""")
    (project / "src/main.rs").write_bytes((schema / "generator.rs").read_bytes())
    subprocess.run(["cargo", "run", "--quiet", "--", str(schema)], cwd=project, check=True)
