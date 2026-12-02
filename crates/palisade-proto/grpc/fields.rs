// Generated from agent.proto and fileid.proto by generate.py.
impl Schema for super::grpc::Subscribe {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
    ];
}
impl Schema for super::grpc::Nudge {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
    ];
}
impl Schema for super::grpc::CheckInReport {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, None),
        Field(5, None),
        Field(6, None),
        Field(7, Some(super::grpc::LocalPolicyStatus::FIELDS)),
        Field(8, None),
        Field(9, None),
        Field(10, None),
        Field(11, Some(super::grpc::ModeReport::FIELDS)),
        Field(12, None),
        Field(13, Some(super::grpc::HealthDetail::FIELDS)),
        Field(14, None),
        Field(15, None),
        Field(16, Some(super::grpc::UpdateReport::FIELDS)),
        Field(17, None),
        Field(18, None),
        Field(19, None),
    ];
}
impl Schema for super::grpc::LocalPolicyStatus {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, Some(super::grpc::PolicySectionHashes::FIELDS)),
    ];
}
impl Schema for super::grpc::PolicySectionHashes {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, None),
    ];
}
impl Schema for super::grpc::ModeReport {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, None),
    ];
}
impl Schema for super::grpc::HealthDetail {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, Some(super::grpc::SubsystemHealth::FIELDS)),
        Field(5, Some(super::grpc::NativePolicyInventory::FIELDS)),
    ];
}
impl Schema for super::grpc::NativePolicyInventory {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, Some(super::grpc::NativePolicy::FIELDS)),
        Field(4, None),
        Field(5, None),
    ];
}
impl Schema for super::grpc::NativePolicy {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, Some(super::grpc::NativeActivation::FIELDS)),
    ];
}
impl Schema for super::grpc::NativeActivation {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
    ];
}
impl Schema for super::grpc::SubsystemHealth {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, None),
    ];
}
impl Schema for super::grpc::UpdateReport {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
    ];
}
impl Schema for super::grpc::UpdateOffer {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
    ];
}
impl Schema for super::grpc::CheckInReply {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, None),
        Field(5, None),
        Field(6, Some(super::grpc::RepositoryCommand::FIELDS)),
        Field(7, None),
        Field(8, Some(super::grpc::UpdateOffer::FIELDS)),
        Field(9, None),
        Field(10, None),
    ];
}
impl Schema for super::grpc::RepositoryCommand {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, None),
        Field(5, None),
        Field(6, None),
        Field(7, None),
        Field(8, None),
        Field(9, None),
    ];
}
impl Schema for super::grpc::PolicyRequest {
    const FIELDS: &'static [Field] = &[
    ];
}
impl Schema for super::grpc::DeltaRequest {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
    ];
}
impl Schema for super::grpc::SignedPolicy {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
    ];
}
impl Schema for super::grpc::UploadBatch {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
    ];
}
impl Schema for super::grpc::EventReceipt {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, Some(super::grpc::RejectedEvent::FIELDS)),
    ];
}
impl Schema for super::grpc::RejectedEvent {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
    ];
}
impl Schema for super::grpc::InventoryReceipt {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, None),
    ];
}
impl Schema for super::grpc::CommandRequest {
    const FIELDS: &'static [Field] = &[
    ];
}
impl Schema for super::grpc::CommandSignature {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
    ];
}
impl Schema for super::grpc::CommandEnvelope {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, Some(super::grpc::CommandSignature::FIELDS)),
    ];
}
impl Schema for super::grpc::CommandBatch {
    const FIELDS: &'static [Field] = &[
        Field(1, Some(super::grpc::CommandEnvelope::FIELDS)),
    ];
}
impl Schema for super::grpc::CommandAck {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
        Field(3, None),
        Field(4, None),
    ];
}
impl Schema for super::grpc::CommandAckBatch {
    const FIELDS: &'static [Field] = &[
        Field(1, Some(super::grpc::CommandAck::FIELDS)),
    ];
}
impl Schema for super::grpc::CommandAckReceipt {
    const FIELDS: &'static [Field] = &[
        Field(1, None),
        Field(2, None),
    ];
}
