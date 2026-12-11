//! The stable registry of bundle keys (#43).
//!
//! Every struct field and enum variant name the bundle encodes has a small
//! integer here, used in place of the name. An ID is never reused or
//! renumbered: a new field or variant gets the next free ID, and a removed
//! one keeps its entry. `tests/golden/bundle-keys.txt` holds every ID
//! ever published, and a test fails if one changes meaning.
//!
//! The sign of an ID says what a reader that does not know it must do when
//! it appears as a map key:
//!
//! - **critical** (0 and up): the reader refuses the bundle, because it
//!   cannot tell how the field changes decisions;
//! - **ignorable** (below 0): the reader skips the entry. Only fields that
//!   never change a decision, such as descriptions, are ignorable.
//!
//! As a value (an enum variant), an unknown ID is always refused.
//!
//! Names are one namespace: `name` is the same key in a rule, a rule set
//! and a location profile. A name that is critical anywhere is critical
//! everywhere.

use std::collections::BTreeMap;
use std::sync::LazyLock;

/// One registered key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    /// The integer written in the bundle.
    pub id: i64,
    /// The field or variant name in the policy model, as serde writes it.
    pub name: &'static str,
    /// The first bundle format version that has it.
    pub since: u16,
}

impl Key {
    /// Whether a reader that does not know the key must refuse the bundle.
    #[must_use]
    pub const fn critical(&self) -> bool {
        self.id >= 0
    }
}

const fn k(id: i64, name: &'static str) -> Key {
    Key { id, name, since: 1 }
}

/// A key added in bundle format 2 (#368).
const fn k2(id: i64, name: &'static str) -> Key {
    Key { id, name, since: 2 }
}

/// Every key, critical first, each in the order it was added.
#[rustfmt::skip]
pub const KEYS: &[Key] = &[
    k(0, "id"), k(1, "match"), k(2, "action"), k(3, "criterion"), k(4, "field"),
    k(5, "operator"), k(6, "values"), k(7, "all"), k(8, "any"), k(9, "not"),
    k(10, "ref"), k(11, "rules"), k(12, "rule_sets"), k(13, "scope"), k(14, "effects"),
    k(15, "enabled"), k(16, "object_types"), k(17, "order"), k(18, "priority"), k(19, "type"),
    k(20, "kind"), k(21, "mode"), k(22, "policy"), k(23, "schema_version"), k(24, "advanced"),
    k(25, "allow_request"), k(26, "allow_tiebreak"), k(27, "allow_unknown_advanced"), k(28, "anchored"), k(29, "auth"),
    k(30, "band"), k(31, "capture_command_line"), k(32, "case_sensitive"), k(33, "cidr"), k(34, "client"),
    k(35, "cloud_device_group"), k(36, "cloud_group"), k(37, "combine"), k(38, "condition"), k(39, "curated_first"),
    k(40, "dates"), k(41, "days"), k(42, "decision_cache_ttl_secs"), k(43, "device_id"), k(44, "device_set"),
    k(45, "device_sets"), k(46, "devices"), k(47, "directory_computer_group"), k(48, "directory_group"), k(49, "disconnected_after_secs"),
    k(50, "display_id"), k(51, "dll_control"), k(52, "dn"), k(53, "dns_suffix"), k(54, "driver_control"),
    k(55, "duration_mins"), k(56, "end"), k(57, "enforcement_override"), k(58, "except_dates"), k(59, "exclude"),
    k(60, "from"), k(61, "gateway_mac"), k(62, "grace_secs"), k(63, "granularity_tiebreak"), k(64, "group_cache_max_age_secs"),
    k(65, "help_url"), k(66, "hostname"), k(67, "hostname_pattern"), k(68, "include"), k(69, "include_sub_ous"),
    k(70, "ip"), k(71, "kill_running"), k(72, "local_group"), k(73, "location_profile"), k(74, "location_profiles"),
    k(75, "log"), k(76, "mandatory"), k(77, "match_ads"), k(78, "max_ancestor_depth"), k(79, "max_instances_per_session"),
    k(80, "mode_by_type"), k(81, "mode_disconnected"), k(82, "mode_options"), k(83, "mode_override"), k(84, "name"),
    k(85, "negate"), k(86, "network"), k(87, "network_set"), k(88, "notification_text"), k(89, "notify"),
    k(90, "object_id"), k(91, "on_unparseable"), k(92, "on_window_close"), k(93, "os"), k(94, "ou"),
    k(95, "override_durations"), k(96, "pin"), k(97, "poll_interval_secs"), k(98, "precedence_model"), k(99, "precedence_options"),
    k(100, "principal_set"), k(101, "principals"), k(102, "priority_direction"), k(103, "profile_id"), k(104, "range"),
    k(105, "read_only"), k(106, "reason_prompt"), k(107, "request_template"), k(108, "revision"), k(109, "rule_set"),
    k(110, "rule_set_scopes"), k(111, "safety_critical"), k(112, "same_tier_tiebreak"), k(113, "schedule"), k(114, "schedule_set"),
    k(115, "scope_paths"), k(116, "scopes"), k(117, "script_control"), k(118, "script_control_by_kind"), k(119, "server_reachable"),
    k(120, "sessions"), k(121, "settings"), k(122, "severity"), k(123, "sid"), k(124, "start"),
    k(125, "subject"), k(126, "suppress_duplicates_secs"), k(127, "tag"), k(128, "tag_output"), k(129, "tags"),
    k(130, "tenant_id"), k(131, "time_zone_basis"), k(132, "timezone_basis"), k(133, "to"), k(134, "token_profile"),
    k(135, "types"), k(136, "unknown_as"), k(137, "upload"), k(138, "user_pattern"), k(139, "well_known"),
    k(140, "windows"), k(141, "most_restrictive"), k(142, "most_permissive"), k(143, "off"), k(144, "audit"),
    k(145, "enforce"), k(146, "none"), k(147, "reauth"), k(148, "mfa"), k(149, "always"),
    k(150, "if_required"), k(151, "inherit"), k(152, "always_enforce"), k(153, "never_enforce"), k(154, "info"),
    k(155, "low"), k(156, "medium"), k(157, "high"), k(158, "critical"), k(159, "hash.sha256"),
    k(160, "hash.sha384"), k(161, "hash.sha512"), k(162, "hash.authenticode_sha256"), k(163, "hash.authenticode_sha1"), k(164, "hash.page_sha256"),
    k(165, "hash.page_sha1"), k(166, "hash.msi_fuzzy_sha256"), k(167, "hash.sha1"), k(168, "hash.md5"), k(169, "signer.publisher"),
    k(170, "signer.issuer"), k(171, "signer.leaf_thumbprint"), k(172, "path.full"), k(173, "path.directory"), k(174, "path.file_name"),
    k(175, "path.extension"), k(176, "meta.original_filename"), k(177, "meta.internal_name"), k(178, "meta.file_description"), k(179, "meta.product_name"),
    k(180, "meta.company_name"), k(181, "meta.file_version"), k(182, "meta.product_version"), k(183, "user.sid"), k(184, "user.name"),
    k(185, "user.groups"), k(186, "user.primary_group"), k(187, "user.is_admin"), k(188, "user.is_elevated"), k(189, "user.is_service_account"),
    k(190, "user.is_system"), k(191, "device.hostname"), k(192, "device.fqdn"), k(193, "device.domain"), k(194, "device.netbios"),
    k(195, "device.ad_site"), k(196, "device.groups"), k(197, "device.tags"), k(198, "device.os_version"), k(199, "device.os_edition"),
    k(200, "device.arch"), k(201, "device.is_server"), k(202, "device.is_domain_controller"), k(203, "device.is_laptop"), k(204, "device.is_vdi"),
    k(205, "device.is_terminal_server"), k(206, "session.type"), k(207, "session.client_hostname"), k(208, "session.is_remote"), k(209, "user.integrity_level"),
    k(210, "user.ou"), k(211, "device.ou"), k(212, "device.os_build"), k(213, "session.id"), k(214, "session.client_ip"),
    k(215, "net.ip"), k(216, "net.mac"), k(217, "net.dns_suffix"), k(218, "net.connected_to_server"), k(219, "net.location"),
    k(220, "time.weekday"), k(221, "time.local_time"), k(222, "time.date"), k(223, "summary"), k(224, "sampled"),
    k(225, "never"), k(226, "disabled"), k(227, "monitor"), k(228, "learning"), k(229, "default"),
    k(230, "custom"), k(231, "executable"), k(232, "library"), k(233, "driver"), k(234, "script.powershell"),
    k(235, "script.batch"), k(236, "script.cmd"), k(237, "script.vbscript"), k(238, "script.jscript"), k(239, "script.wsf"),
    k(240, "script.wsc"), k(241, "script.python"), k(242, "script.java"), k(243, "script.reg"), k(244, "script.other"),
    k(245, "installer"), k(246, "compiled_html"), k(247, "html_application"), k(248, "control_panel_applet"), k(249, "packaged_app"),
    k(250, "command"), k(251, "com_object"), k(252, "warn"), k(253, "warn_then_terminate"), k(254, "equals"),
    k(255, "not_equals"), k(256, "starts_with"), k(257, "ends_with"), k(258, "contains"), k(259, "not_contains"),
    k(260, "wildcard"), k(261, "not_wildcard"), k(262, "regex"), k(263, "not_regex"), k(264, "version_eq"),
    k(265, "version_gt"), k(266, "version_ge"), k(267, "version_lt"), k(268, "version_le"), k(269, "version_between"),
    k(270, "member_of"), k(271, "not_member_of"), k(272, "is_true"), k(273, "is_false"), k(274, "eq"),
    k(275, "ne"), k(276, "gt"), k(277, "ge"), k(278, "lt"), k(279, "le"),
    k(280, "between"), k(281, "ip_in_cidr"), k(282, "ip_between"), k(283, "ip_wildcard"), k(284, "any_of"),
    k(285, "all_of"), k(286, "weekday_in"), k(287, "time_between"), k(288, "date_between"), k(289, "deny_wins"),
    k(290, "allow_wins"), k(291, "specificity"), k(292, "first_match"), k(293, "lower_wins"), k(294, "higher_wins"),
    k(295, "allowlist"), k(296, "blocklist"), k(297, "baseline"), k(298, "trust"), k(299, "elevation"),
    k(300, "containment"), k(301, "mixed"), k(302, "process_user"), k(303, "session_user"), k(304, "parent_process_user"),
    k(305, "console"), k(306, "rdp"), k(307, "remote_shell"), k(308, "service"), k(309, "batch"),
    k(310, "deny"), k(311, "allow"), k(312, "device_local"), k(313, "utc"), k(314, "user_local"),
    k(315, "direct"), k(316, "chained"), k(317, "no_match"), k(318, "immediate"), k(319, "batched"),
    k(320, "local_only"), k(321, "mon"), k(322, "tue"), k(323, "wed"), k(324, "thu"),
    k(325, "fri"), k(326, "sat"), k(327, "sun"), k(328, "everyone"), k(329, "authenticated_users"),
    k(330, "administrators"), k(331, "users"), k(332, "system"), k(333, "local_service"), k(334, "network_service"),
    k(335, "interactive"), k(336, "remote_desktop_users"), k(337, "domain_controllers"), k(338, "powershell"), k(339, "cmd"),
    k(340, "vbscript"), k(341, "jscript"), k(342, "wsf"), k(343, "wsc"), k(344, "python"),
    k(345, "java"), k(346, "reg"), k(347, "other"), k(348, "allow_contained"), k(349, "allow_elevated"),
    k(350, "trust_source"), k(351, "ignore"), k(352, "defer"), k(353, "message_template"), k(354, "entries"),
    k(355, "text"), k(356, "format_version"), k(357, "tenant"), k(358, "target"), k(359, "group"),
    k(360, "device"), k(361, "policy_version"), k(362, "min_agent_version"), k(363, "generated_at"), k(364, "expires_at"),
    k(365, "major"), k(366, "minor"), k(367, "patch"), k(368, "source_revisions"), k(369, "policies"),
    k(370, "libraries"), k(371, "document"), k(372, "metadata_digest"), k(373, "header"), k(374, "body"),
    k(375, "accept_status"), k(376, "activates_at"), k(377, "ads"), k(378, "allow_always_local"), k(379, "allow_digest_mismatch"),
    k(380, "allow_once"), k(381, "baseline_only"), k(382, "block"), k(383, "broad_wildcard"), k(384, "by_location"),
    k(385, "by_origin"), k(386, "by_type"), k(387, "catalog"), k(388, "catalog_signed"), k(389, "cn"),
    k(390, "component"), k(391, "contradiction"), k(392, "convert_to_audit"), k(393, "counter_report_hours"), k(394, "countersigned"),
    k(395, "deactivate"), k(396, "delete_after_days"), k(397, "detect"), k(398, "digest_mismatch"), k(399, "disallowed_algorithms"),
    k(400, "driver_boot_policy"), k(401, "duplicate_principal"), k(402, "duplicate_rule"), k(403, "e8_ml1"), k(404, "e8_ml2"),
    k(405, "e8_ml3"), k(406, "email_attachment"), k(407, "embedded"), k(408, "error"), k(409, "exception_without_expiry"),
    k(410, "expired"), k(411, "expired_rule_present"), k(412, "expiring_soon"), k(413, "expiring_soon_days"), k(414, "expiry_notice_days"),
    k(415, "fallback"), k(416, "full_dn"), k(417, "future_dated_metadata"), k(418, "governance"), k(419, "ineffective_vs_mandatory"),
    k(420, "intermediate"), k(421, "internet"), k(422, "leaf"), k(423, "local_approval_scope"), k(424, "local_approve"),
    k(425, "md2"), k(426, "md5"), k(427, "min_key_bits"), k(428, "missing_justification"), k(429, "network_share"),
    k(430, "o"), k(431, "on_expire"), k(432, "optical"), k(433, "options"), k(434, "other_fixed"),
    k(435, "password"), k(436, "position"), k(437, "preexisting"), k(438, "preexisting_policy"), k(439, "preset"),
    k(440, "program_files"), k(441, "prompt"), k(442, "regex_cost"), k(443, "removable"), k(444, "removable_copy"),
    k(445, "request_approval"), k(446, "require_justification"), k(447, "restrict"), k(448, "restrict_profile"), k(449, "restricted_publisher_broad"),
    k(450, "review_overdue"), k(451, "revoked"), k(452, "revoked_or_expired_signer"), k(453, "root"), k(454, "scope_limits"),
    k(455, "sha1"), k(456, "sha256"), k(457, "sha384"), k(458, "sha512"), k(459, "shadowed"),
    k(460, "signature_index"), k(461, "signed_after"), k(462, "signer"), k(463, "signer.eku"), k(464, "signer.leaf_thumbprint_sha1"),
    k(465, "signer.pca"), k(466, "signer.root_thumbprint"), k(467, "signer.root_thumbprint_sha1"), k(468, "signer.tbs_hash"), k(469, "source"),
    k(470, "stale_after_days"), k(471, "stale_rule"), k(472, "temp"), k(473, "temp_approval_days"), k(474, "timeout_secs"),
    k(475, "too_many_hash_rules"), k(476, "treat_as_unknown"), k(477, "trusted_source"), k(478, "unknown"), k(479, "untrusted_root"),
    k(480, "user"), k(481, "user_profile"), k(482, "user_writable_other"), k(483, "user_writable_path_allow"), k(484, "valid"),
    k(485, "valid_expired_timestamped"), k(486, "vulnerable_version_allowed"), k(487, "warning"), k(488, "weak_identity"), k(489, "resolved_version"),
    k(490, "content"), k(491, "base_bundle_hash"), k(492, "result_bundle_hash"), k(493, "ops"), k(494, "put_rule_set"),
    k(495, "remove_rule_set"), k(496, "put_rule"), k(497, "remove_rule"), k(498, "put_policy"), k(499, "put_libraries"),
    k(500, "put_sources"), k(501, "signer.spki_sha256"), k(502, "meta.legal_copyright"), k(503, "meta.language"), k(504, "meta.file_name_fallback"),
    k(505, "meta.file_size"), k(506, "meta.pe_machine"), k(507, "meta.pe_subsystem"), k(508, "meta.is_dotnet"), k(509, "msi.product_code"),
    k(510, "msi.upgrade_code"), k(511, "msi.product_name"), k(512, "msi.manufacturer"), k(513, "msi.product_version"), k(514, "msi.package_code"),
    k(515, "catch_all"), k(516, "confirm_permit_all"), k(517, "max_criteria_per_rule"), k(518, "max_tree_depth"), k(519, "max_values_per_criterion"),
    k(520, "hash_with_other_criteria"), k(521, "path.drive_type"), k(522, "path.bus"), k(523, "path.is_unc"), k(524, "path.is_ads"),
    k(525, "path.share"), k(526, "path.user_can_change_acl"), k(527, "meta.detected_type"), k(528, "meta.extension_type"), k(529, "env.var"),
    k(530, "reg.key"), k(531, "reg.value"), k(532, "fs.file"), k(533, "fs.folder"), k(534, "exists"),
    k(535, "not_exists"), k(536, "value_name"), k(537, "attribute"), k(538, "process.command_line"), k(539, "process.argv"),
    k(540, "arg_index"), k(541, "evaluate"), k(542, "once_per_session"), k(543, "once_per_boot"), k(544, "on_policy_change"),
    k(545, "condition_budget_ms"), k2(546, "set"), k2(547, "hash_set"), k2(548, "digests"), k2(549, "put_library"),
    k2(550, "remove_library"), k2(551, "patch_hash_set"), k2(552, "base_version"), k2(553, "add"), k2(554, "remove"),
    k2(555, "time_box"), k2(556, "until"), k2(557, "reason"), k2(558, "ticket"), k2(559, "paths"),
    k2(560, "processes"), k2(561, "signed_only"), k2(562, "triggers"), k2(563, "post_trigger_secs"), k2(564, "capture_modules"),
    k2(565, "generation_style"), k2(566, "extra_denied"), k2(567, "path"), k2(568, "descendants"), k2(569, "process_start"),
    k2(570, "path_write"), k2(571, "install_detected"), k2(572, "recommended_rules"), k2(573, "hashes_only"), k2(574, "perf"),
    k2(575, "exclusions"), k2(576, "cpu_avg_pct"), k2(577, "cpu_burst_pct"), k2(578, "memory_soft_mb"), k2(579, "memory_hard_mb"),
    k2(580, "io_read_mbps_background"), k2(581, "disk_space_min_free_mb"), k2(582, "on_battery"), k2(583, "by_device_class"), k2(584, "workstation"),
    k2(585, "server"), k2(586, "multi_session"), k2(587, "pause"), k2(588, "reduce"), k2(589, "normal"),
    k2(590, "inventory_exclusions"), k2(591, "hash_skip_paths"), k2(592, "monitoring_exclusions"), k2(593, "pattern"), k2(594, "case_sensitivity_defaults"),
    k2(595, "admin_sids"), k2(596, "meta"), k2(597, "msi"), k2(598, "session"), k2(599, "net"),
    k2(600, "process"), k2(601, "env"), k2(602, "group_resolution_offline"), k2(603, "use_cache"), k2(604, "treat_as_not_member"),
    k2(605, "package.family_name"), k2(606, "comms"), k2(607, "checkin_interval_s"), k2(608, "jitter_pct"), k2(609, "heartbeat_only"),
    k2(610, "max_upload_kbps"), k2(611, "on_metered"), k2(612, "inventory_upload_interval_s"), k2(613, "identity_upload_interval_s"), k2(614, "endpoints"),
    k2(615, "url"), k2(616, "failover"), k2(617, "loadbalance"), k2(618, "push_enabled"), k2(619, "grpc_retry_interval_s"),
    k2(620, "event_upload_interval_s"), k2(621, "pac_url"), k2(622, "file_upload"), k2(623, "allowed"), k2(624, "exclude_paths"),
    k2(625, "require_user_notice"), k2(626, "ui"), k2(627, "hide_uninstall"), k2(628, "uninstall"), k2(629, "allow_without_token_when_unmanaged"),
    k2(630, "break_glass"), k2(631, "stopcode_enabled"), k2(632, "stopcode_hash"), k2(633, "cli_password_hash"), k2(634, "daily_code_enabled"),
    k2(635, "daily_code_tolerance_days"), k2(636, "cli_lockout_threshold"), k2(637, "cli_lockout_window_secs"), k2(638, "cli_lockout_duration_secs"), k2(639, "cli_lockout_progressive"),
    k2(640, "events"), k2(641, "allowed_mode"), k2(642, "first_seen_ever_full"), k2(643, "summary_window_secs"), k2(644, "block_dedup_window_secs"),
    k2(645, "disabled_types"), k2(646, "excluded_extensions"), k2(647, "exclude_filters"), k2(648, "ignore_filters_rules"), k2(649, "redact_cmdline_patterns"),
    k2(650, "hash_usernames"), k2(651, "drop_fields"), k2(652, "complete"), k2(653, "first_seen"), k2(654, "per_rule"),
    k2(655, "predicate"), k2(656, "op"), k2(657, "value"), k2(658, "parent.path"), k2(659, "parent.file_name"),
    k2(660, "parent.hash_sha256"), k2(661, "parent.publisher"), k2(662, "grandparent.path"), k2(663, "grandparent.file_name"), k2(664, "grandparent.hash_sha256"),
    k2(665, "grandparent.publisher"), k2(666, "tamper"), k2(667, "level"), k2(668, "minimal"), k2(669, "moderate"),
    k2(670, "strong"), k2(671, "config_read_level"), k2(672, "safe_mode_register"), k2(673, "integrity_check_interval_s"), k2(674, "clock_skew_threshold_s"),
    k2(675, "cpu_hard_cap_pct"), k2(676, "inventory"), k2(677, "scan_cluster_shared_volumes"), k2(678, "vdi"), k2(679, "non_persistent"),
    k2(680, "identity_mode"), k2(681, "per_clone"), k2(682, "reuse_by_hostname"), k2(683, "reuse_by_persistent_id"), k2(684, "stale_after_hours"),
    k2(685, "logoff_flush_timeout_secs"), k2(686, "logon_grace"), k2(687, "max_duration_secs"), k2(688, "end_on_shell_start"), k2(689, "update"),
    k2(690, "manual"), k2(691, "auto"), k2(692, "pinned"), k2(693, "pinned_version"), k2(694, "latest"),
    k2(695, "n_minus"), k2(696, "releases_behind"), k2(697, "adoption_delay_days"), k2(698, "window"), k2(699, "start_hour"),
    k2(700, "end_hour"), k2(701, "max_concurrent_pct"), k2(702, "max_per_hour"), k2(703, "allow_downgrade"), k2(704, "restart_policy"),
    k2(705, "prompt_user"), k2(706, "force_in_window"), k2(707, "block_external_updates"), k2(708, "commit_timeout_secs"), k2(709, "min_battery_pct"),
    k2(710, "initial_learning_hours"), k2(711, "wait_for_baseline"), k2(712, "implicit_baseline_on_enforce"), k2(713, "existing_at_install"), k2(714, "seen_during_learning"),
    k2(715, "auto_promote"), k2(716, "daily"), k2(717, "on_window_end"), k2(718, "policy_apply_window"), k2(719, "jitter_s"),
    k2(720, "scan_priority"), k2(721, "file_signing"), k2(722, "code_roots"), k2(723, "tsa_roots"), k2(724, "crls"),
    k2(725, "offline_threshold_s"), k2(726, "volumes"), k2(727, "os_only"), k2(728, "all_fixed"), k2(729, "all_fixed_and_removable"),
    k2(730, "custom_volumes"), k2(731, "network_paths"), k2(732, "include_archives"), k2(733, "skip_os_vendor_signed_in_windir"), k2(734, "max_file_size_for_hash"),
    k2(735, "ads_scan"), k2(736, "sniff_unknown_extensions"),
    k2(737, "hash.script_normalised_sha256"), k2(738, "script.type"), k2(739, "script.processor"), k2(740, "python.module"), k2(741, "process.param"),
    k2(742, "process.decoded_cmdline"), k2(743, "process.arg_count"), k2(744, "creator.path"), k2(745, "creator.file_name"), k2(746, "creator.hash_sha256"),
    k2(747, "creator.publisher"), k2(748, "logical_parent.path"), k2(749, "logical_parent.file_name"), k2(750, "logical_parent.hash_sha256"), k2(751, "logical_parent.publisher"),
    k2(752, "any_ancestor.path"), k2(753, "any_ancestor.file_name"), k2(754, "any_ancestor.hash_sha256"), k2(755, "any_ancestor.publisher"), k2(756, "scripts"),
    k2(757, "all_descendants"), k2(758, "allowed_modules"), k2(759, "amsi"), k2(760, "audit_only"), k2(761, "block_in_memory_assembly_load"),
    k2(762, "block_interactive_for_non_admins"), k2(763, "block_network_scripts"), k2(764, "block_relocated_interpreters"), k2(765, "block_renamed_interpreters"), k2(766, "block_scripts_on_network_paths"),
    k2(767, "block_unpacked_classpath"), k2(768, "block_untrusted_dll_loads"), k2(769, "block_v2_downgrade"), k2(770, "builtin"), k2(771, "builtin_dynamic_code_pack"),
    k2(772, "collect_clm_analytic_events"), k2(773, "constrained"), k2(774, "constrained_always"), k2(775, "constrained_for_untrusted"), k2(776, "content_rules"),
    k2(777, "custom_host"), k2(778, "custom_types"), k2(779, "default_mode"), k2(780, "definition_kind"), k2(781, "deny_for_non_admins"),
    k2(782, "deny_mshta"), k2(783, "digest"), k2(784, "direct_children"), k2(785, "display_name"), k2(786, "dot_net"),
    k2(787, "dotnet_reflection"), k2(788, "enlightened"), k2(789, "explicit_processor"), k2(790, "extensions"), k2(791, "extra_extensions"),
    k2(792, "extra_processors"), k2(793, "file_association"), k2(794, "file_only"), k2(795, "file_only_entry"), k2(796, "flexibility"),
    k2(797, "full"), k2(798, "full_language_risk_acknowledged"), k2(799, "host_exceptions"), k2(800, "inspect_custom_actions"), k2(801, "inspect_launcher_stubs"),
    k2(802, "invocation"), k2(803, "ism_category"), k2(804, "language_mode"), k2(805, "legacy_env_lockdown_fallback"), k2(806, "linux"),
    k2(807, "literal"), k2(808, "lolbin_packs"), k2(809, "mac_os"), k2(810, "macro"), k2(811, "matcher"),
    k2(812, "max_buffer_kib"), k2(813, "mitre_tags"), k2(814, "needle"), k2(815, "notes"), k2(816, "on_untrusted_script"),
    k2(817, "open_as_executable_processes"), k2(818, "os_logging"), k2(819, "platforms"), k2(820, "power_shell"), k2(821, "process_creation_cmdline_audit"),
    k2(822, "processors"), k2(823, "protected_apps"), k2(824, "protected_descendants"), k2(825, "ps_module_logging"), k2(826, "ps_script_block_logging"),
    k2(827, "ps_transcription"), k2(828, "read_as_execute"), k2(829, "require_signed_installers"), k2(830, "require_signed_wsh"), k2(831, "run_constrained"),
    k2(832, "script"), k2(833, "signal_lockdown_via_probe"), k2(834, "standard"), k2(835, "strict"), k2(836, "strict_script_signers"),
    k2(837, "token_sequence"), k2(838, "tokens"), k2(839, "vba"), k2(840, "verify_script_signatures"), k2(841, "wmi"),
    k2(842, "wsh"), k2(843, "wsh_logging"), k2(844, "path.requested"), k2(845, "subsystem_processes"),
    k2(846, "admin_removal"), k2(847, "privileged_groups"), k2(848, "admin_hygiene"), k2(849, "custom_groups"), k2(850, "preserve"),
    k2(851, "principal"), k2(852, "hosts"), k2(853, "preserve_justification"), k2(854, "preserve_owner"), k2(855, "preserve_review_by"),
    k2(856, "auto_remove_on_expiry"), k2(857, "preserve_domain_admins"), k2(858, "break_glass_account"), k2(859, "action_on_member"), k2(860, "builtin_admin"),
    k2(861, "notify_logoff"), k2(862, "force_logoff_after_minutes"), k2(863, "kill_elevated_processes_of_removed_users"), k2(864, "restore_on_disable"), k2(865, "restore_on_uninstall"),
    k2(866, "sweep_minutes"), k2(867, "protect_local_account_creation"), k2(868, "inactive_days"), k2(869, "builtin_admin_password_max_age_days"), k2(870, "require_password_solution"),
    k2(871, "report_only"), k2(872, "remove_once"), k2(873, "move_to_users"), k2(874, "keep"), k2(875, "disable"),
    k2(876, "elevated_apps"), k2(877, "everyone_except_preserved"), k2(878, "power_users"), k2(879, "account_operators"), k2(880, "server_operators"),
    k2(881, "print_operators"), k2(882, "backup_operators"), k2(883, "ras_and_ias_servers"), k2(884, "network_configuration_operators"), k2(885, "hyper_v_administrators"),
    k2(886, "remote_management_users"), k2(887, "groups"),
    k2(888, "memory_protection"), k2(889, "features"), k2(890, "overrides"), k2(891, "compatibility"), k2(892, "hijack_parents"),
    k2(893, "shellcode_apis"), k2(894, "never_kill"), k2(895, "file_name"), k2(896, "path_glob"), k2(897, "publisher"),
    k2(898, "product"), k2(899, "nx_enforce"), k2(900, "force_relocate_images"), k2(901, "bottom_up_randomisation"), k2(902, "high_entropy"),
    k2(903, "control_flow_guard"), k2(904, "shellcode_api_guard"), k2(905, "dynamic_code_prohibit"), k2(906, "signed_images_only"), k2(907, "block_remote_images"),
    k2(908, "block_low_integrity_images"), k2(909, "child_process_block"), k2(910, "image_hijack_detect"), k2(911, "kill_on_ban"), k2(912, "process_create"),
    k2(913, "remote_thread_create"), k2(914, "file_delete"), k2(915, "file_write"), k2(916, "image_map"),
    k2(917, "office_macro"), k2(918, "office_macro_policy"), k2(919, "builtin_macro_pack"), k2(920, "block_from_internet_origin"), k2(921, "trusted_publishers"),
    k2(922, "publisher_review_days"), k2(923, "sha256_thumbprint"), k2(924, "review_owner"), k2(925, "reviewed_on"), k2(926, "office_version"),
    k2(927, "defaults"), k2(928, "apps"), k2(929, "vba_off"), k2(930, "require_v3_signatures"), k2(931, "block_xlm_macros"),
    k2(932, "macro_runtime_scan"), k2(933, "vba_warnings"), k2(934, "block_internet_macros"), k2(935, "disable_trusted_locations"), k2(936, "block_network_trusted_locations"),
    k2(937, "disable_unsigned_addins"), k2(938, "no_trust_bar_for_unsigned"), k2(939, "packager_prompt"), k2(940, "unmanaged"), k2(941, "disable_all"),
    k2(942, "disable_except_signed"), k2(943, "disable_with_notification"), k2(944, "disallow"), k2(945, "word_processor"), k2(946, "spreadsheet"),
    k2(947, "presentation"), k2(948, "database"), k2(949, "diagramming"), k2(950, "desktop_publishing"), k2(951, "mail_client"),
    k(-1, "description"), k(-2, "hidden"), k(-3, "category_path"), k(-4, "version"), k(-5, "allow_child_suppress"),
];

static BY_NAME: LazyLock<BTreeMap<&'static str, i64>> =
    LazyLock::new(|| KEYS.iter().map(|k| (k.name, k.id)).collect());

static BY_ID: LazyLock<BTreeMap<i64, &'static str>> =
    LazyLock::new(|| KEYS.iter().map(|k| (k.id, k.name)).collect());

/// The ID of a name, if it is registered.
#[must_use]
pub fn id(name: &str) -> Option<i64> {
    BY_NAME.get(name).copied()
}

/// The name of an ID, if it is registered.
#[must_use]
pub fn name(id: i64) -> Option<&'static str> {
    BY_ID.get(&id).copied()
}

#[cfg(test)]
mod tests;
