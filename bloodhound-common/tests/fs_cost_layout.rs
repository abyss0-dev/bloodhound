use bloodhound_common::{
    fs_wire, EventHeader, ExecvePayload, OpenatPayload, PathPayload, RawSyscallPayload,
    TwoPathPayload,
};

#[test]
fn native_capture_sizes_match_the_offline_cost_account() {
    assert_eq!(EventHeader::SIZE, 96);
    assert_eq!(RawSyscallPayload::SIZE, 64);
    assert_eq!(PathPayload::SIZE, 8);
    assert_eq!(TwoPathPayload::SIZE, 8);
    assert_eq!(ExecvePayload::SIZE, 8);
    assert_eq!(OpenatPayload::SIZE, 40);
    assert_eq!(fs_wire::SIZE, 208);
}
