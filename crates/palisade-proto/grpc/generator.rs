use prost::Message as _;
use std::fmt::Write as _;

fn main() {
    let dir = std::path::PathBuf::from(std::env::args_os().nth(1).unwrap());
    let descriptor = std::env::current_dir()
        .unwrap()
        .join("agent-descriptor.bin");
    let mut builder = tonic_prost_build::configure()
        .build_transport(false)
        .emit_rerun_if_changed(false)
        .out_dir(&dir)
        .file_descriptor_set_path(&descriptor)
        .codec_path("crate::comms::strict::StrictCodec");
    for name in [
        "CheckInReport",
        "CheckInReply",
        "LocalPolicyStatus",
        "PolicySectionHashes",
        "ModeReport",
        "ClassDefaults",
        "ClassMode",
        "HealthDetail",
        "HealthDelta",
        "SelftestSummary",
        "SelftestCheck",
        "NativePolicyPatch",
        "SelftestPatch",
        "SubsystemHealth",
        "NativePolicyInventory",
        "NativePolicy",
        "NativeActivation",
        "UpdateReport",
        "UpdateOffer",
        "RepositoryCommand",
        "EventReceipt",
        "RejectedEvent",
        "InventoryReceipt",
        "CommandSignature",
        "CommandEnvelope",
        "CommandBatch",
        "CommandAck",
        "CommandAckBatch",
        "CommandAckReceipt",
        "FileIdentityRecord",
        "FileHashes",
        "FileSignature",
        "PeIdentity",
        "FilePathInfo",
        "FileTimestamps",
    ] {
        builder = builder.message_attribute(name, "#[derive(serde::Serialize, serde::Deserialize)] #[serde(default, deny_unknown_fields)]");
    }
    builder = builder.message_attribute(
        "DegradedReasons",
        "#[derive(serde::Serialize, serde::Deserialize)] #[serde(transparent)]",
    );
    for name in [
        "sha256",
        "recompute",
        "path_hint",
        "reason",
        "max_size",
        "requested_by",
        "path_prefix",
    ] {
        builder = builder.field_attribute(
            format!("RepositoryCommand.{name}"),
            r#"#[serde(skip_serializing_if = "Option::is_none")]"#,
        );
    }
    for name in [
        "CommandAck.detail",
        "NativePolicyPatch.value",
        "SelftestPatch.value",
    ] {
        builder = builder.field_attribute(
            name,
            r#"#[serde(skip_serializing_if = "Option::is_none")]"#,
        );
    }
    builder
        .compile_protos(
            &[dir.join("agent.proto"), dir.join("fileid.proto")],
            &[dir.clone()],
        )
        .unwrap();
    // Use protoc's descriptor so nested messages and oneof field numbers
    // stay in lockstep with the actual schema on both sides of the channel.
    let encoded = std::fs::read(descriptor).unwrap();
    let descriptor = prost_types::FileDescriptorSet::decode(&*encoded).unwrap();
    let mut output = String::from("// Generated from agent.proto and fileid.proto by generate.py.\n");
    for file in descriptor.file {
        if file.package() != "palisade.agent.v1" {
            continue;
        }
        for message in file.message_type {
            writeln!(output, "impl Schema for super::grpc::{} {{", message.name()).unwrap();
            output.push_str("    const FIELDS: &'static [Field] = &[\n");
            for f in &message.field {
                let child = if f.r#type() == prost_types::field_descriptor_proto::Type::Message {
                    let child = f.type_name().rsplit('.').next().unwrap();
                    format!("Some(super::grpc::{child}::FIELDS)")
                } else {
                    "None".into()
                };
                writeln!(output, "        Field({}, {child}),", f.number()).unwrap();
            }
            output.push_str("    ];\n}\n");
        }
    }
    std::fs::write(dir.join("fields.rs"), output).unwrap();
}
