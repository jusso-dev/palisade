(function() {
    var type_impls = Object.fromEntries([["palisade_agent",[]],["palisade_policy",[]],["palisade_server",[]]]);
    if (window.register_type_impls) {
        window.register_type_impls(type_impls);
    } else {
        window.pending_type_impls = type_impls;
    }
})()
//{"start":55,"fragment_lengths":[21,23,23]}